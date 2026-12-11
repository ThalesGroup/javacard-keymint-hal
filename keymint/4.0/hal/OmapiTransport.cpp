/*
 **
 ** Copyright 2020, The Android Open Source Project
 **
 ** Licensed under the Apache License, Version 2.0 (the "License");
 ** you may not use this file except in compliance with the License.
 ** You may obtain a copy of the License at
 **
 **     http://www.apache.org/licenses/LICENSE-2.0
 **
 ** Unless required by applicable law or agreed to in writing, software
 ** distributed under the License is distributed on an "AS IS" BASIS,
 ** WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 ** See the License for the specific language governing permissions and
 ** limitations under the License.
 */
#define LOG_TAG "OmapiTransport"
#include "OmapiTransport.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>
#include <iomanip>
#include <future>
#include <chrono>
#include <thread>

#include <android-base/logging.h>
#include <android-base/properties.h>

#define MAX_SEND_COUNT 5
#define INIT_RETRY_DELAY 1000 //ms
#define PROP_KEYMINT_CLOSE_CHANNEL "vendor.keymint.closechannel"
#define PROP_KEYMINT_VENDOR "persist.vendor.keymint.applet"

namespace keymint::javacard {

uint8_t OMAPI_SELECTABLE_AID_THALES[] = {0xA0, 0x00, 0x00, 0x00, 0x18, 0x43, 0x43, 0x43, 0x43, 0x43, 0x42, 0x41, 0x01};
uint8_t OMAPI_SELECTABLE_AID_GOOGLE[] = {0xA0, 0x00, 0x00, 0x08, 0x44, 0x00, 0x00, 0xAA, 0x01};
uint8_t *OMAPI_KEYMINT_APPLET_AID;
uint8_t OMAPI_AID_SIZE;
//constexpr uint8_t OMAPI_KEYMINT_APPLET_AID[] = {0xA0, 0x00, 0x00, 0x00, 0x62, 0x03,
//                                          0x02, 0x0C, 0x01, 0x01, 0x01};
std::string const OMAPI_ESE_READER_PREFIX = "eSE";
constexpr const char omapiServiceName[] =
        "android.se.omapi.ISecureElementService/default";

class SEListener : public ::aidl::android::se::omapi::BnSecureElementListener {};

static uint8_t initCounter = 0;
keymaster_error_t OmapiTransport::initialize() {
    std::vector<std::string> readers = {};
    LOG(DEBUG) << "Initialize the secure element connection";

    sessionCount = 0;
    if(android::base::GetProperty(PROP_KEYMINT_VENDOR, "") != "Google") {
        LOG(DEBUG) << "Initialize the AID to be Thales";
        OMAPI_KEYMINT_APPLET_AID = OMAPI_SELECTABLE_AID_THALES;
        OMAPI_AID_SIZE = 13;
    } else {
        LOG(DEBUG) << "Initialize the AID to be Google";
        OMAPI_KEYMINT_APPLET_AID = OMAPI_SELECTABLE_AID_GOOGLE;
        OMAPI_AID_SIZE = 9;
    }

        LOG(DEBUG) << "Close all existing connection if any";
        closeConnection();
        readers.clear();
        mVSReaders.clear();  // Also clear the readers map

        // Get OMAPI vendor stable service handler
        ::ndk::SpAIBinder ks2Binder(AServiceManager_checkService(omapiServiceName));
        omapiSeService = aidl::android::se::omapi::ISecureElementService::fromBinder(ks2Binder);

        if (omapiSeService == nullptr) {
            LOG(ERROR) << "Failed to start omapiSeService null";
            return static_cast<keymaster_error_t>(KM_ERROR_HARDWARE_NOT_YET_AVAILABLE);
        }

        // Get available readers
        auto status = omapiSeService->getReaders(&readers);
        if (!status.isOk()) {
            LOG(ERROR) << "getReaders failed to get available readers: " << status.getMessage();
            return static_cast<keymaster_error_t>(KM_ERROR_HARDWARE_NOT_YET_AVAILABLE);
        }

    // Get SE readers handlers
        for (const auto& readerName : readers){
            std::shared_ptr<::aidl::android::se::omapi::ISecureElementReader> reader;
            status = omapiSeService->getReader(readerName, &reader);
            if (!status.isOk() || reader == nullptr) {
                LOG(ERROR) << "getReader for " << readerName.c_str()
                           << " Failed: " << status.getMessage();
                return static_cast<keymaster_error_t>(KM_ERROR_HARDWARE_NOT_YET_AVAILABLE);
            }
            mVSReaders[readerName] = reader;
        }

        // Find eSE reader, as of now assumption is only eSE available on device
        LOG(DEBUG) << "Finding eSE reader";
        eSEReader = nullptr;
        if (mVSReaders.size() > 0) {
            for (const auto& [name, reader] : mVSReaders) {
                if (name.find(OMAPI_ESE_READER_PREFIX, 0) != std::string::npos) {
                    LOG(DEBUG) << "eSE reader found: " << name;
                    eSEReader = reader;
                    break;
                }
            }
        }

        if (eSEReader == nullptr) {
            LOG(ERROR) << "secure element reader " << OMAPI_ESE_READER_PREFIX << " not found";
            return static_cast<keymaster_error_t>(KM_ERROR_HARDWARE_NOT_YET_AVAILABLE);
        }

        // Success! Check if SE is present
        bool isSecureElementPresent = false;
        auto res = eSEReader->isSecureElementPresent(&isSecureElementPresent);
        if (!res.isOk()) {
            eSEReader = nullptr;
            LOG(ERROR) << "isSecureElementPresent error: " << res.getMessage();
            return static_cast<keymaster_error_t>(KM_ERROR_HARDWARE_NOT_YET_AVAILABLE);
        }

        if (!isSecureElementPresent) {
            LOG(ERROR) << "secure element not found";
            eSEReader = nullptr;
            return static_cast<keymaster_error_t>(KM_ERROR_HARDWARE_NOT_YET_AVAILABLE);
        }

        // All checks passed - initialization successful
        LOG(INFO) << "SE initialization successful";

        deathRecipient_ = ::ndk::ScopedAIBinder_DeathRecipient(
            AIBinder_DeathRecipient_new([](void* cookie) {
                auto* self = static_cast<OmapiTransport*>(cookie);
                LOG(ERROR) << "OMAPI service binder died, clearing SE instance";
                self->tryCloseConnection();
            })
        );
        AIBinder_linkToDeath(omapiSeService->asBinder().get(), deathRecipient_.get(), this);

        #ifdef ENABLE_SESSION_TIMEOUT
            omapiSessionTimer.init(this);
        #endif
        return KM_ERROR_OK;
}

bool OmapiTransport::internalTransmitApdu(
    std::shared_ptr<aidl::android::se::omapi::ISecureElementReader> reader,
    std::vector<uint8_t> apdu, std::vector<uint8_t>& transmitResponse) {

    std::future<bool> result = std::async(std::launch::async, [this, reader, apdu, &transmitResponse]() {
        std::lock_guard<std::mutex> lock(connectionMutex);

        LOG(DEBUG) << "internalTransmitApdu: trasmitting data to secure element";

#ifdef ENABLE_SESSION_TIMEOUT
        // Stop the timer
        LOG(DEBUG) << "Stop timeout if any.";
        omapiSessionTimer.stop();
#endif

        if (reader == nullptr) {
            LOG(ERROR) << "eSE reader is null";
            return false;
        }

        bool result = true;
        auto res = ndk::ScopedAStatus::ok();
        if(session != nullptr) {
            res = session->isClosed(&result);
            if (!res.isOk()) {
                LOG(ERROR) << "isClosed error: " << res.getMessage();
                session->close();
                session = nullptr;
                return false;
            }
        }
        if(result) {
            res = reader->openSession(&session);
            if (!res.isOk()) {
                LOG(ERROR) << "openSession error: " << res.getMessage();
                session = nullptr;
                return false;
            }
            if (session == nullptr) {
                LOG(ERROR) << "Could not open session null";
                return false;
            }
        }

        result = true;
        if(channel != nullptr) {
            res = channel->isClosed(&result);
            if (!res.isOk()) {
                LOG(ERROR) << "isClosed error: " << res.getMessage();
                channel->close();
                channel = nullptr;
                session->close();
                session = nullptr;
                return false;
            }
        }

        int size = OMAPI_AID_SIZE;
        std::vector<uint8_t> aid(OMAPI_KEYMINT_APPLET_AID, OMAPI_KEYMINT_APPLET_AID + size);
        if (result) {
            auto mSEListener = ndk::SharedRefBase::make<SEListener>();
            res = session->openLogicalChannel(aid, 0x00, mSEListener, &channel);
            if (!res.isOk()) {
                LOG(ERROR) << "openLogicalChannel error: " << res.getMessage();
                session->close();
                session = nullptr;
                return false;
            }
            if (channel == nullptr) {
                LOG(ERROR) << "Could not open channel null";
                session->close();
                session = nullptr;
                return false;
            }
        }

        std::vector<uint8_t> selectResponse = {};
        res = channel->getSelectResponse(&selectResponse);
        if (!res.isOk()) {
            LOG(ERROR) << "getSelectResponse error: " << res.getMessage();
            channel->close();
            channel = nullptr;
            session->close();
            session = nullptr;
            return false;
        }

        if ((selectResponse.size() < 2)
            || ((selectResponse[selectResponse.size() -1] & 0xFF) != 0x00)
            || ((selectResponse[selectResponse.size() -2] & 0xFF) != 0x90))
        {
            LOG(ERROR) << "Failed to select the Applet.";
            channel->close();
            channel = nullptr;
            session->close();
            session = nullptr;
            return false;
        }

        res = channel->transmit(apdu, &transmitResponse);

        LOG(INFO) << "STATUS OF TRANSMIT: " << res.getExceptionCode()
                  << " Message: " << res.getMessage();

#ifdef ENABLE_SESSION_TIMEOUT
        LOG(DEBUG) << "Start timeout before closing channels ";
        if ( apdu.size() > 2 && apdu.at(1) == 0x30 ) {
            sessionCount++;
        } else if ( apdu.size() > 2 && ( apdu.at(1) == 0x32 || apdu.at(1) == 0x33) ) {
            if (sessionCount >= 1)
                sessionCount--;
        }
        if ( sessionCount > 0 ) {
            omapiSessionTimer.start(SESSION_TIMEOUT_300S);
        } else {
            omapiSessionTimer.start(SESSION_TIMEOUT_20S);
        }
#endif

        if (!res.isOk()) {
            LOG(ERROR) << "transmit error: " << res.getMessage();
            channel->close();
            channel = nullptr;
            session->close();
            session = nullptr;
            return false;
        }

        return true;
    });
    return result.get();
}

keymaster_error_t OmapiTransport::openConnection() {

    // if already conection setup done, no need to initialise it again.
    if (isConnected()) {
        return KM_ERROR_OK;
    }
    return initialize();
}

keymaster_error_t OmapiTransport::sendData(const vector<uint8_t>& inData, vector<uint8_t>& output) {

    if (!isConnected()) {
        // Try to initialize connection to eSE
        LOG(INFO) << "Failed to send data, try to initialize connection SE connection";
        auto res = initialize();
        if (res != KM_ERROR_OK) {
            LOG(ERROR) << "Failed to send data, initialization not completed";
            return res;
        }
    }

    if (eSEReader != nullptr) {
        LOG(DEBUG) << "Sending apdu data to secure element: " << OMAPI_ESE_READER_PREFIX;
        if(internalTransmitApdu(eSEReader, inData, output)) {
            if(android::base::GetBoolProperty(PROP_KEYMINT_CLOSE_CHANNEL, false))
                closeConnection();
            return KM_ERROR_OK;
        } else {
            LOG(ERROR) << "SE call failed";
            return KM_ERROR_SECURE_HW_COMMUNICATION_FAILED;
        }
    } else {
        LOG(ERROR) << "secure element reader " << OMAPI_ESE_READER_PREFIX << " not found";
        return KM_ERROR_SECURE_HW_COMMUNICATION_FAILED;
    }
}

keymaster_error_t OmapiTransport::closeConnection() {
    std::future<keymaster_error_t> result = std::async(std::launch::async, [this]() {
        std::lock_guard<std::mutex> lock(connectionMutex);
#ifdef ENABLE_SESSION_TIMEOUT
        omapiSessionTimer.stop();
#endif
        LOG(DEBUG) << "Closing all connections";
        if (channel != nullptr && !channel->close().isOk())
            LOG(WARNING) << "Failed to close channel";
        if (session != nullptr && !session->close().isOk())
            LOG(WARNING) << "Failed to close session";
        if (omapiSeService != nullptr) {
            if (mVSReaders.size() > 0) {
                for (const auto& [name, reader] : mVSReaders) {
                    if (!reader->closeSessions().isOk())
                        LOG(WARNING) << "Failed to close sessions for reader: " << name;
                }
                mVSReaders.clear();
            }
        }
        // Release SE Callback references first (channel/session/reader): SE HAL dead detection
        // removes its references to these objects before releasing the service
        channel = nullptr;
        session = nullptr;
        eSEReader = nullptr;
        // Then release SE Service
        if (omapiSeService != nullptr) {
            AIBinder_unlinkToDeath(omapiSeService->asBinder().get(), deathRecipient_.get(), this);
            omapiSeService = nullptr;
        }
        return KM_ERROR_OK;
    });
    return result.get();
}

bool OmapiTransport::tryCloseConnection() {
    std::unique_lock<std::mutex> lock(connectionMutex, std::try_to_lock);
    if (!lock.owns_lock()) {
        LOG(ERROR) << "OmapiTransport::tryCloseConnection: mutex busy";
        return false;
    }
    if (channel != nullptr) channel->close();
    if (session != nullptr) session->close();
    if (omapiSeService != nullptr) {
        for (const auto& [name, reader] : mVSReaders) {
            reader->closeSessions();
        }
        mVSReaders.clear();
    }
    // Release SE Callback references first (channel/session/reader): SE HAL dead detection
    // removes its references to these objects before releasing the service
    channel = nullptr;
    session = nullptr;
    eSEReader = nullptr;
    // Then release SE Service
    omapiSeService = nullptr;
    return true;
}

bool OmapiTransport::isConnected() {
    // Check already initialization completed or not
    std::future<bool> result = std::async(std::launch::async, [this]() {
        std::lock_guard<std::mutex> lock(connectionMutex);
        if (omapiSeService != nullptr && eSEReader != nullptr) {
                LOG(DEBUG) << "Connection initialization already completed";
            return true;
        }

        LOG(DEBUG) << "Connection initialization not completed";
        return false;
    });
    return result.get();
}

}
