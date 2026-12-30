/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <gtest/gtest.h>

#include "avsession_log.h"
#include "avsession_errors.h"
#include "avsession_info.h"
#include "audio_info.h"
#include "system_ability_definition.h"
#include "string_wrapper.h"
#include "want_params_wrapper.h"
#include "int_wrapper.h"
#include "avrouter_impl.h"
#include "pcm_cast_session.h"
#include "collaboration_manager_hiplay.h"
#include "avsession_service.h"

using namespace testing::ext;
using namespace OHOS::AVSession;

namespace OHOS {
namespace AVSession {

static OHOS::sptr<AVSessionService> g_AVSessionService {nullptr};

#ifdef CASTPLUS_CAST_ENGINE_ENABLE
class MockAVCastProvider : public AVCastProvider {
public:
    int32_t Init() override { return AVSESSION_SUCCESS; }
    int32_t StartDeviceLogging(int32_t fd, uint32_t maxSize) override { return AVSESSION_SUCCESS; }
    int32_t StopDeviceLogging() override { return AVSESSION_SUCCESS; }
    bool StartDiscovery(int castCapability, std::vector<std::string> drmSchemes) override { return true; }
    void StopDiscovery() override {}
    int32_t SetDiscoverable(const bool enable) override { return AVSESSION_SUCCESS; }
    void Release() override {}
    bool RegisterCastStateListener(std::shared_ptr<IAVCastStateListener> listener) override { return true; }
    bool UnRegisterCastStateListener(std::shared_ptr<IAVCastStateListener> listener) override { return true; }
    bool AddCastDevice(int castId, DeviceInfo deviceInfo, uint32_t spid) override { return true; }
    bool AddCastDeviceWithConnectionConfig(int castId, DeviceInfo deviceInfo, uint32_t spid,
        CastEngine::ConnectionConfig connectionConfig) override
    {
        return addDeviceResult_;
    }
    bool RemoveCastDevice(int castId, DeviceInfo deviceInfo,
        const DeviceRemoveAction deviceRemoveAction = DeviceRemoveAction::ACTION_DISCONNECT) override
    {
        return true;
    }
    int StartCastSession(uint32_t prototype, bool isPcm) override { return startCastSessionResult_; }
    void StopCastSession(int castId) override {}
    std::shared_ptr<IAVCastControllerProxy> GetRemoteController(int castId) override { return nullptr; }
    bool RegisterCastSessionStateListener(int castId,
        std::shared_ptr<IAVCastSessionStateListener> listener) override { return true; }
    bool UnRegisterCastSessionStateListener(int castId,
        std::shared_ptr<IAVCastSessionStateListener> listener) override { return true; }
    bool SetStreamState(int64_t castHandle, DeviceInfo deviceInfo) override { return true; }
    int64_t GetMirrorCastHandle() override { return -1; }
    bool GetRemoteNetWorkId(int32_t castId, std::string deviceId, std::string &networkId) override { return false; }
    bool GetRemoteDrmCapabilities(int32_t castId, std::string deviceId,
        std::vector<std::string> &drmCapabilities) override { return false; }
    bool GetRemoteDeviceType(int32_t castId, std::string deviceId, uint16_t &deviceType) override { return false; }
    int32_t GetProtocolType(uint32_t castProtocolType) override { return 0; }
    void SendCommandArgsToCast(const int32_t castId, const int32_t commandType,
        const std::string& params) override {}
    std::string QueryCastSessionId(const int32_t castId) override { return ""; }

    int startCastSessionResult_ = 1;
    bool addDeviceResult_ = true;
};

// RAII guard so the AVRouter singleton is restored even if a test aborts early.
class MockCastProviderGuard {
public:
    explicit MockCastProviderGuard(const std::shared_ptr<AVCastProvider>& provider)
    {
        auto& router = static_cast<AVRouterImpl&>(AVRouter::GetInstance());
        router.castHandleToInfoMap_.clear();
        router.mirrorSessionMap_.clear();
        auto manager = std::make_shared<AVCastProviderManager>();
        manager->Init(0, provider);
        // providerId 0 is used by StartCast/AddDevice, providerNumberEnableDefault_ (1) by GetMirrorCastHandle.
        router.providerManagerMap_[0] = manager;
        router.providerManagerMap_[1] = manager;
    }

    ~MockCastProviderGuard()
    {
        auto& router = static_cast<AVRouterImpl&>(AVRouter::GetInstance());
        router.providerManagerMap_.erase(0);
        router.providerManagerMap_.erase(1);
        router.castHandleToInfoMap_.clear();
        router.mirrorSessionMap_.clear();
    }

    MockCastProviderGuard(const MockCastProviderGuard&) = delete;
    MockCastProviderGuard& operator=(const MockCastProviderGuard&) = delete;
};
#endif // CASTPLUS_CAST_ENGINE_ENABLE

class PcmCastSessionTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
};

void PcmCastSessionTest::SetUpTestCase()
{
    SLOGD("set up test case PcmCastSessionTest");
}

void PcmCastSessionTest::TearDownTestCase()
{
    SLOGD("tear down test case PcmCastSessionTest");
}

void PcmCastSessionTest::SetUp()
{
    SLOGD("set up test function in PcmCastSessionTest");
    g_AVSessionService = new AVSessionService(OHOS::AVSESSION_SERVICE_ID);
    g_AVSessionService->InitKeyEvent();
}

void PcmCastSessionTest::TearDown()
{
    SLOGD("tear down test function in PcmCastSessionTest");
}

/**
 * @tc.name: UpdatePcmCastSession003
 * @tc.desc: test UpdatePcmCastSession
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
static HWTEST_F(PcmCastSessionTest, UpdatePcmCastSession003, TestSize.Level1)
{
    CHECK_AND_RETURN(g_AVSessionService != nullptr);
    SLOGI("UpdatePcmCastSession003 begin!");
#ifdef CASTPLUS_CAST_ENGINE_ENABLE
    shared_ptr<PcmCastSession> pcmCastSession = std::make_shared<PcmCastSession>();
    pcmCastSession->descriptor_.sessionId_ = "hiplayDefault";
    pcmCastSession->tempDeviceInfo_.hiPlayDeviceInfo_.castMode_ = HiPlayCastMode::APP_LEVEL;

    AVSessionDescriptor descriptorTmp;
    descriptorTmp.sessionId_ = "1234";
    descriptorTmp.sessionTag_ = "1234";
    pcmCastSession->UpdatePcmCastSession(descriptorTmp);
    EXPECT_EQ(pcmCastSession->descriptor_.sessionId_, "1234");

    pcmCastSession->descriptor_.sessionId_ = "hiplayDefault";
    pcmCastSession->tempDeviceInfo_.hiPlayDeviceInfo_.castMode_ = HiPlayCastMode::DEVICE_LEVEL;
    pcmCastSession->UpdatePcmCastSession(descriptorTmp);
    EXPECT_EQ(pcmCastSession->descriptor_.sessionId_, "hiplayDefault");

#endif
    SLOGI("UpdatePcmCastSession003 end!");
}

/**
 * @tc.name: ServiceStartStopCast001
 * @tc.desc: Cover if StartCast for pcm device
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
static HWTEST_F(PcmCastSessionTest, ServiceStartStopCast001, TestSize.Level1)
{
    CHECK_AND_RETURN(g_AVSessionService != nullptr);
#ifdef CASTPLUS_CAST_ENGINE_ENABLE
    DeviceInfo deviceInfo;
    deviceInfo.deviceId_ = "deviceId";
    deviceInfo.supportedProtocols_ = ProtocolType::TYPE_CAST_PLUS_AUDIO;
    AAFwk::WantParams commandArgs;

    shared_ptr<PcmCastSession> pcmCastSession = std::make_shared<PcmCastSession>();

    pcmCastSession->collaborationNeedNetworkId_ = "deviceId";
    pcmCastSession->DealCollaborationPublishState(5, deviceInfo);
    pcmCastSession->DealCollaborationPublishState(0, deviceInfo);
    pcmCastSession->DealCollaborationPublishState(6, deviceInfo);
    pcmCastSession->DealCollaborationPublishState(1, deviceInfo);

    pcmCastSession->OnCastStateChange(5, deviceInfo, false, 0);
    pcmCastSession->OnCastStateChange(0, deviceInfo, false, 0);
    pcmCastSession->OnCastStateChange(6, deviceInfo, true, 0);
    pcmCastSession->OnCastStateChange(1, deviceInfo, true, 0);
    pcmCastSession->needHandleTimer_ = true;
    pcmCastSession->OnCastStateChange(3, deviceInfo, true, 0);
    pcmCastSession->needHandleTimer_ = false;

    pcmCastSession->collaborationNeedNetworkId_.clear();
    pcmCastSession->DealCollaborationPublishState(5, deviceInfo);
    pcmCastSession->collaborationNeedNetworkId_.clear();
    pcmCastSession->DealCollaborationPublishState(0, deviceInfo);
    pcmCastSession->collaborationNeedNetworkId_.clear();
    pcmCastSession->DealCollaborationPublishState(6, deviceInfo);
    pcmCastSession->collaborationNeedNetworkId_.clear();
    pcmCastSession->DealCollaborationPublishState(1, deviceInfo);

    pcmCastSession->CastStateCommandParams(commandArgs);
    pcmCastSession->DestroyTask();
    pcmCastSession->GetCastMode();
    pcmCastSession->CheckIsCasting();
    pcmCastSession->GetDescriptor();
#endif
    EXPECT_NE(g_AVSessionService, nullptr);
}

/**
 * @tc.name: ServiceStartStopCast002
 * @tc.desc: Cover if StartCast for pcm device
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
static HWTEST_F(PcmCastSessionTest, ServiceStartStopCast002, TestSize.Level1)
{
    CHECK_AND_RETURN(g_AVSessionService != nullptr);
#ifdef CASTPLUS_CAST_ENGINE_ENABLE
    shared_ptr<PcmCastSession> pcmCastSession = std::make_shared<PcmCastSession>();
    pcmCastSession->castState_ = 2;

    OutputDeviceInfo outputDeviceInfo;
    std::vector<DeviceInfo> deviceInfos_;
    DeviceInfo deviceInfo;
    deviceInfo.deviceId_ = "testDeviceId";
    deviceInfo.hiPlayDeviceInfo_.supportCastMode_ = 1;
    deviceInfos_.push_back(deviceInfo);

    outputDeviceInfo.deviceInfos_ = deviceInfos_;
    AVSessionDescriptor descriptor;
    descriptor.outputDeviceInfo_ = outputDeviceInfo;
    descriptor.outputDeviceInfo_.deviceInfos_[0].screenId_ = -1;
    pcmCastSession->descriptor_ = descriptor;
    std::string args = R"({"code":0,"mode":1,"uid":1000,"deviceId":"1234567890"})";
    pcmCastSession->OnSystemCommonEvent("HIPLAY_CAST_MODE_CHANGE_RESULT", args);
    args = R"({"code":0,"mode":2,"uid":1000,"deviceId":"1234567890"})";
    pcmCastSession->OnSystemCommonEvent("HIPLAY_CAST_MODE_CHANGE_RESULT", args);

    descriptor.outputDeviceInfo_.deviceInfos_[0].screenId_ = 0;
    pcmCastSession->descriptor_ = descriptor;
    args = R"({"code":0,"mode":1,"uid":1000,"deviceId":"1234567890"})";
    pcmCastSession->OnSystemCommonEvent("HIPLAY_CAST_MODE_CHANGE_RESULT", args);
    args = R"({"code":0,"mode":2,"uid":1000,"deviceId":"1234567890"})";
    pcmCastSession->OnSystemCommonEvent("HIPLAY_CAST_MODE_CHANGE_RESULT", args);
#endif
    EXPECT_NE(g_AVSessionService, nullptr);
}

/**
 * @tc.name: ServiceStartStopCast003
 * @tc.desc: Cover if StartCast for pcm device
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
static HWTEST_F(PcmCastSessionTest, ServiceStartStopCast003, TestSize.Level1)
{
    CHECK_AND_RETURN(g_AVSessionService != nullptr);
#ifdef CASTPLUS_CAST_ENGINE_ENABLE
    OutputDeviceInfo outputDeviceInfo;
    std::vector<DeviceInfo> deviceInfos_;
    DeviceInfo deviceInfo;
    deviceInfo.deviceId_ = "deviceId";
    deviceInfo.supportedProtocols_ = ProtocolType::TYPE_CAST_PLUS_AUDIO;
    deviceInfo.hiPlayDeviceInfo_.supportCastMode_ = 1;
    deviceInfos_.push_back(deviceInfo);
    outputDeviceInfo.deviceInfos_ = deviceInfos_;

    shared_ptr<PcmCastSession> pcmCastSession = std::make_shared<PcmCastSession>();

    pcmCastSession->multiDeviceState_ = MultiDeviceState::DEFAULT;
    pcmCastSession->OnCastStateChange(5, deviceInfo, false, 0);

    pcmCastSession->multiDeviceState_ = MultiDeviceState::CASTING_SWITCH_DEVICE;
    pcmCastSession->OnCastStateChange(5, deviceInfo, false, 0);
#endif
    EXPECT_NE(g_AVSessionService, nullptr);
}

/**
 * @tc.name: ServiceStartStopCast004
 * @tc.desc: Cover if StartCast for pcm device
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
static HWTEST_F(PcmCastSessionTest, ServiceStartStopCast004, TestSize.Level1)
{
    CHECK_AND_RETURN(g_AVSessionService != nullptr);

    shared_ptr<PcmCastSession> pcmCastSession = std::make_shared<PcmCastSession>();
    std::string args = R"({"modelId":"ZAB3","subModelId":"10"})";
    pcmCastSession->OnSystemCommonEvent("UPDATE_DEVICE_INFO", args);

    EXPECT_EQ(pcmCastSession->GetModuleId(), "ZAB3");
    EXPECT_EQ(pcmCastSession->GetSubModuleId(), "10");
}

static HWTEST_F(PcmCastSessionTest, SendStateChangeRequest001, TestSize.Level0)
{
    SLOGI("SendStateChangeRequest001 begin!");
    SessionToken sessionToken;
    sessionToken.sessionId = "pcmCastSession";
    sessionToken.uid = 12345;
    shared_ptr<PcmCastSession> pcmCastSession = std::make_shared<PcmCastSession>();
    int32_t ret = pcmCastSession->SendStateChangeRequest(sessionToken);
    EXPECT_EQ(ret, AVSESSION_SUCCESS);
    SLOGI("SendStateChangeRequest001 end!");
}

/**
 * @tc.name: PcmCastSessionReportSessionCast001
 * @tc.desc: Test PcmCastSession::ReportSessionCast with deviceInfo
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
static HWTEST_F(PcmCastSessionTest, PcmCastSessionReportSessionCast001, TestSize.Level0)
{
    CHECK_AND_RETURN(g_AVSessionService != nullptr);
#ifdef CASTPLUS_CAST_ENGINE_ENABLE
    shared_ptr<PcmCastSession> pcmCastSession = std::make_shared<PcmCastSession>();
    int castState = 10;
    int reasonCode = 0;
    pcmCastSession->ReportSessionCast(castState, reasonCode);
    pcmCastSession->DestroyTask();
#endif
    EXPECT_NE(g_AVSessionService, nullptr);
}

/**
 * @tc.name: PcmCastSessionReportSessionCast002
 * @tc.desc: Test PcmCastSession::ReportSessionCast
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
static HWTEST_F(PcmCastSessionTest, PcmCastSessionReportSessionCast002, TestSize.Level0)
{
    CHECK_AND_RETURN(g_AVSessionService != nullptr);
#ifdef CASTPLUS_CAST_ENGINE_ENABLE
    shared_ptr<PcmCastSession> pcmCastSession = std::make_shared<PcmCastSession>();
    int castState = 10;
    int reasonCode = 10014;
    pcmCastSession->ReportSessionCast(castState, reasonCode);
    pcmCastSession->DestroyTask();
#endif
    EXPECT_NE(g_AVSessionService, nullptr);
}

/**
 * @tc.name: PcmCastSessionReportSessionCast003
 * @tc.desc: Test PcmCastSession::ReportSessionCast
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
static HWTEST_F(PcmCastSessionTest, PcmCastSessionReportSessionCast003, TestSize.Level0)
{
    CHECK_AND_RETURN(g_AVSessionService != nullptr);
#ifdef CASTPLUS_CAST_ENGINE_ENABLE
    shared_ptr<PcmCastSession> pcmCastSession = std::make_shared<PcmCastSession>();
    int castState = 0;
    int reasonCode = 10014;
    pcmCastSession->ReportSessionCast(castState, reasonCode);
    pcmCastSession->DestroyTask();
#endif
    EXPECT_NE(g_AVSessionService, nullptr);
}

/**
 * @tc.name: PcmCastSessionStartCast001
 * @tc.desc: Test PcmCastSession::StartCast with valid hiplayscreen outputDeviceInfo
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
static HWTEST_F(PcmCastSessionTest, PcmCastSessionStartCast001, TestSize.Level0)
{
    CHECK_AND_RETURN(g_AVSessionService != nullptr);
#ifdef CASTPLUS_CAST_ENGINE_ENABLE
    shared_ptr<PcmCastSession> pcmCastSession = std::make_shared<PcmCastSession>();
    OutputDeviceInfo outputDeviceInfo;
    DeviceInfo deviceInfo;
    deviceInfo.deviceId_ = "testDeviceId";
    deviceInfo.castCategory_ = AVCastCategory::CATEGORY_LOCAL;
    deviceInfo.supportedProtocols_ = 2;
    outputDeviceInfo.deviceInfos_.push_back(deviceInfo);
    std::pair<std::string, std::string> serviceNameStatePair;
    SessionToken sessionToken;
    sessionToken.sessionId = "pcmCastSession";
    pcmCastSession->StartCast(outputDeviceInfo, serviceNameStatePair, sessionToken);
    pcmCastSession->DestroyTask();
#endif
    EXPECT_NE(g_AVSessionService, nullptr);
}

/**
 * @tc.name: PcmCastSessionStartCast002
 * @tc.desc: Test PcmCastSession::StartCast with valid hiplayscreen outputDeviceInfo
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
static HWTEST_F(PcmCastSessionTest, PcmCastSessionStartCast002, TestSize.Level0)
{
    CHECK_AND_RETURN(g_AVSessionService != nullptr);
#ifdef CASTPLUS_CAST_ENGINE_ENABLE
    shared_ptr<PcmCastSession> pcmCastSession = std::make_shared<PcmCastSession>();
    OutputDeviceInfo outputDeviceInfo;
    DeviceInfo deviceInfo;
    deviceInfo.deviceId_ = "testDeviceId";
    deviceInfo.castCategory_ = AVCastCategory::CATEGORY_LOCAL;
    deviceInfo.supportedProtocols_ = 8;
    outputDeviceInfo.deviceInfos_.push_back(deviceInfo);
    std::pair<std::string, std::string> serviceNameStatePair;
    SessionToken sessionToken;
    sessionToken.sessionId = "pcmCastSession";
    pcmCastSession->StartCast(outputDeviceInfo, serviceNameStatePair, sessionToken);
    pcmCastSession->DestroyTask();
#endif
    EXPECT_NE(g_AVSessionService, nullptr);
}

/**
 * @tc.name: PcmCastSessionStartCast003
 * @tc.desc: Test PcmCastSession::StartCast with commandArgs
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
static HWTEST_F(PcmCastSessionTest, PcmCastSessionStartCast003, TestSize.Level0)
{
    CHECK_AND_RETURN(g_AVSessionService != nullptr);
#ifdef CASTPLUS_CAST_ENGINE_ENABLE
    shared_ptr<PcmCastSession> pcmCastSession = std::make_shared<PcmCastSession>();
    OutputDeviceInfo outputDeviceInfo;
    DeviceInfo deviceInfo;
    deviceInfo.deviceId_ = "testDeviceId";
    deviceInfo.castCategory_ = AVCastCategory::CATEGORY_LOCAL;
    deviceInfo.supportedProtocols_ = ProtocolType::TYPE_CAST_PLUS_AUDIO;
    outputDeviceInfo.deviceInfos_.push_back(deviceInfo);
    std::pair<std::string, std::string> serviceNameStatePair;
    SessionToken sessionToken;
    sessionToken.sessionId = "pcmCastSession";
    OHOS::AAFwk::WantParams commandArgs;
    commandArgs.SetParam("connect_type", OHOS::AAFwk::String::Box("CONNECT_TO_NFC"));
    int32_t ret = pcmCastSession->StartCast(outputDeviceInfo, serviceNameStatePair, sessionToken, commandArgs);
    EXPECT_EQ(ret, ERR_WAIT_ALLCONNECT_TIMEOUT);
    pcmCastSession->DestroyTask();
#endif
    EXPECT_NE(g_AVSessionService, nullptr);
}

/**
 * @tc.name: PcmCastSessionStartCast004
 * @tc.desc: Test PcmCastSession::StartCast with valid hiplay outputDeviceInfo
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
static HWTEST_F(PcmCastSessionTest, PcmCastSessionStartCast004, TestSize.Level0)
{
    CHECK_AND_RETURN(g_AVSessionService != nullptr);
#ifdef CASTPLUS_CAST_ENGINE_ENABLE
    shared_ptr<PcmCastSession> pcmCastSession = std::make_shared<PcmCastSession>();
    OutputDeviceInfo outputDeviceInfo;
    DeviceInfo deviceInfo;
    deviceInfo.deviceId_ = "testDeviceId";
    deviceInfo.castCategory_ = AVCastCategory::CATEGORY_LOCAL;
    deviceInfo.supportedProtocols_ = ProtocolType::TYPE_CAST_PLUS_AUDIO;
    outputDeviceInfo.deviceInfos_.push_back(deviceInfo);
    pcmCastSession->descriptor_.outputDeviceInfo_ = outputDeviceInfo;
    pcmCastSession->castHandle_ = 1;
    pcmCastSession->castHandleDeviceId_ = "testDeviceId";
    std::pair<std::string, std::string> serviceNameStatePair;
    SessionToken sessionToken;
    sessionToken.sessionId = "pcmCastSession";
    sessionToken.uid = 5678;
    OHOS::AAFwk::WantParams commandArgs;
    int32_t ret = pcmCastSession->StartCast(outputDeviceInfo, serviceNameStatePair, sessionToken, commandArgs);
    EXPECT_EQ(ret, ERR_REPEAT_CAST);
    pcmCastSession->DestroyTask();
#endif
    EXPECT_NE(g_AVSessionService, nullptr);
}

/**
 * @tc.name: PcmCastSessionStartCast005
 * @tc.desc: Test StartCast without screen and without connect_type routes to SubStartCast
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
static HWTEST_F(PcmCastSessionTest, PcmCastSessionStartCast005, TestSize.Level0)
{
    CHECK_AND_RETURN(g_AVSessionService != nullptr);
#ifdef CASTPLUS_CAST_ENGINE_ENABLE
    shared_ptr<PcmCastSession> pcmCastSession = std::make_shared<PcmCastSession>();
    OutputDeviceInfo outputDeviceInfo;
    DeviceInfo deviceInfo;
    deviceInfo.deviceId_ = "testDeviceId";
    deviceInfo.supportedProtocols_ = ProtocolType::TYPE_CAST_PLUS_STREAM;
    outputDeviceInfo.deviceInfos_.push_back(deviceInfo);
    std::pair<std::string, std::string> serviceNameStatePair;
    SessionToken sessionToken;
    sessionToken.sessionId = "otherSessionId";
    CollaborationManagerHiPlay::GetInstance()->applyResultFlag_ = true;
    OHOS::AAFwk::WantParams commandArgs;
    int32_t ret = pcmCastSession->StartCast(outputDeviceInfo, serviceNameStatePair, sessionToken, commandArgs);
    EXPECT_NE(ret, AVSESSION_SUCCESS);
    pcmCastSession->DestroyTask();
#endif
    EXPECT_NE(g_AVSessionService, nullptr);
}

/**
 * @tc.name: PcmCastSessionStartCastWithConnectionConfig001
 * @tc.desc: Test StartCastWithConnectionConfig with NFC scene and invalid port
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
static HWTEST_F(PcmCastSessionTest, PcmCastSessionStartCastWithConnectionConfig001, TestSize.Level0)
{
    CHECK_AND_RETURN(g_AVSessionService != nullptr);
#ifdef CASTPLUS_CAST_ENGINE_ENABLE
    shared_ptr<PcmCastSession> pcmCastSession = std::make_shared<PcmCastSession>();
    OutputDeviceInfo outputDeviceInfo;
    DeviceInfo deviceInfo;
    deviceInfo.deviceId_ = "testDeviceId";
    deviceInfo.castCategory_ = AVCastCategory::CATEGORY_LOCAL;
    deviceInfo.supportedProtocols_ = ProtocolType::TYPE_CAST_PLUS_AUDIO;
    outputDeviceInfo.deviceInfos_.push_back(deviceInfo);
    std::pair<std::string, std::string> serviceNameStatePair;
    SessionToken sessionToken;
    sessionToken.sessionId = "pcmCastSession";
    OHOS::AAFwk::WantParams commandArgs;
    commandArgs.SetParam("IP", OHOS::AAFwk::String::Box("192.168.1.1"));
    commandArgs.SetParam("connect_type", OHOS::AAFwk::String::Box("CONNECT_TO_NFC"));
    int32_t ret = pcmCastSession->StartCastWithConnectionConfig(outputDeviceInfo, serviceNameStatePair,
        sessionToken, commandArgs);
    EXPECT_EQ(ret, AVSESSION_ERROR);
#endif
    EXPECT_NE(g_AVSessionService, nullptr);
}

/**
 * @tc.name: PcmCastSessionStartCastWithConnectionConfig002
 * @tc.desc: Test StartCastWithConnectionConfig with NFC scene and invalid ip
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
static HWTEST_F(PcmCastSessionTest, PcmCastSessionStartCastWithConnectionConfig002, TestSize.Level0)
{
    CHECK_AND_RETURN(g_AVSessionService != nullptr);
#ifdef CASTPLUS_CAST_ENGINE_ENABLE
    shared_ptr<PcmCastSession> pcmCastSession = std::make_shared<PcmCastSession>();
    OutputDeviceInfo outputDeviceInfo;
    DeviceInfo deviceInfo;
    deviceInfo.deviceId_ = "testDeviceId";
    deviceInfo.castCategory_ = AVCastCategory::CATEGORY_LOCAL;
    deviceInfo.supportedProtocols_ = ProtocolType::TYPE_CAST_PLUS_AUDIO;
    outputDeviceInfo.deviceInfos_.push_back(deviceInfo);
    std::pair<std::string, std::string> serviceNameStatePair;
    SessionToken sessionToken;
    sessionToken.sessionId = "pcmCastSession";
    OHOS::AAFwk::WantParams commandArgs;
    commandArgs.SetParam("PORT", OHOS::AAFwk::Integer::Box(8080));
    commandArgs.SetParam("connect_type", OHOS::AAFwk::String::Box("CONNECT_TO_NFC"));
    int32_t ret = pcmCastSession->StartCastWithConnectionConfig(outputDeviceInfo, serviceNameStatePair,
        sessionToken, commandArgs);
    EXPECT_EQ(ret, AVSESSION_ERROR);
#endif
    EXPECT_NE(g_AVSessionService, nullptr);
}

/**
 * @tc.name: PcmCastSessionStartCastWithConnectionConfig003
 * @tc.desc: Test StartCastWithConnectionConfig screen scene with mock provider, covers isScreen true branches
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
static HWTEST_F(PcmCastSessionTest, PcmCastSessionStartCastWithConnectionConfig003, TestSize.Level0)
{
    CHECK_AND_RETURN(g_AVSessionService != nullptr);
#ifdef CASTPLUS_CAST_ENGINE_ENABLE
    auto mockProvider = std::make_shared<MockAVCastProvider>();
    MockCastProviderGuard guard(mockProvider);
    shared_ptr<PcmCastSession> pcmCastSession = std::make_shared<PcmCastSession>();
    OutputDeviceInfo outputDeviceInfo;
    DeviceInfo deviceInfo;
    deviceInfo.deviceId_ = "testDeviceId";
    deviceInfo.castCategory_ = AVCastCategory::CATEGORY_LOCAL;
    deviceInfo.supportedProtocols_ = ProtocolType::TYPE_CAST_PLUS_STREAM;
    deviceInfo.hiPlayDeviceInfo_.castMode_ = 99;
    outputDeviceInfo.deviceInfos_.push_back(deviceInfo);
    std::pair<std::string, std::string> serviceNameStatePair;
    SessionToken sessionToken;
    sessionToken.sessionId = "pcmCastSession";
    OHOS::AAFwk::WantParams commandArgs;
    commandArgs.SetParam("connect_type", OHOS::AAFwk::String::Box("CONNECT_TO_SCREEN"));
    commandArgs.SetParam("PIN_CODE", OHOS::AAFwk::String::Box("123456"));
    int32_t ret = pcmCastSession->StartCastWithConnectionConfig(outputDeviceInfo, serviceNameStatePair,
        sessionToken, commandArgs);
    EXPECT_EQ(ret, AVSESSION_SUCCESS);
    // isScreen true keeps the original castMode (PrepareCastDeviceInfo does not overwrite it)
    EXPECT_EQ(pcmCastSession->GetCastMode(), 99);
    EXPECT_NE(pcmCastSession->extraInfo_.find("TV"), std::string::npos);
#endif
    EXPECT_NE(g_AVSessionService, nullptr);
}

/**
 * @tc.name: PcmCastSessionStartCastWithConnectionConfig004
 * @tc.desc: Test StartCastWithConnectionConfig NFC scene with mock provider, covers isScreen false branches
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
static HWTEST_F(PcmCastSessionTest, PcmCastSessionStartCastWithConnectionConfig004, TestSize.Level0)
{
    CHECK_AND_RETURN(g_AVSessionService != nullptr);
#ifdef CASTPLUS_CAST_ENGINE_ENABLE
    auto mockProvider = std::make_shared<MockAVCastProvider>();
    MockCastProviderGuard guard(mockProvider);
    shared_ptr<PcmCastSession> pcmCastSession = std::make_shared<PcmCastSession>();
    OutputDeviceInfo outputDeviceInfo;
    DeviceInfo deviceInfo;
    deviceInfo.deviceId_ = "testDeviceId";
    deviceInfo.castCategory_ = AVCastCategory::CATEGORY_LOCAL;
    deviceInfo.supportedProtocols_ = ProtocolType::TYPE_CAST_PLUS_AUDIO;
    deviceInfo.hiPlayDeviceInfo_.castMode_ = 99;
    outputDeviceInfo.deviceInfos_.push_back(deviceInfo);
    std::pair<std::string, std::string> serviceNameStatePair;
    SessionToken sessionToken;
    sessionToken.sessionId = "pcmCastSession";
    OHOS::AAFwk::WantParams commandArgs;
    commandArgs.SetParam("connect_type", OHOS::AAFwk::String::Box("CONNECT_TO_NFC"));
    commandArgs.SetParam("PORT", OHOS::AAFwk::Integer::Box(8080));
    commandArgs.SetParam("IP", OHOS::AAFwk::String::Box("192.168.1.1"));
    int32_t ret = pcmCastSession->StartCastWithConnectionConfig(outputDeviceInfo, serviceNameStatePair,
        sessionToken, commandArgs);
    EXPECT_EQ(ret, AVSESSION_SUCCESS);
    // isScreen false overwrites castMode with DEVICE_LEVEL for pcmCastSession
    EXPECT_EQ(pcmCastSession->GetCastMode(), HiPlayCastMode::DEVICE_LEVEL);
    EXPECT_NE(pcmCastSession->extraInfo_.find("SPEAKER"), std::string::npos);
#endif
    EXPECT_NE(g_AVSessionService, nullptr);
}

/**
 * @tc.name: PcmCastSessionPrepareCastDeviceInfo001
 * @tc.desc: Test PrepareCastDeviceInfo keeps input castMode and uid untouched when isScreen is true
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
static HWTEST_F(PcmCastSessionTest, PcmCastSessionPrepareCastDeviceInfo001, TestSize.Level0)
{
    CHECK_AND_RETURN(g_AVSessionService != nullptr);
#ifdef CASTPLUS_CAST_ENGINE_ENABLE
    shared_ptr<PcmCastSession> pcmCastSession = std::make_shared<PcmCastSession>();
    OutputDeviceInfo outputDeviceInfo;
    DeviceInfo deviceInfo;
    deviceInfo.deviceId_ = "testDeviceId";
    deviceInfo.supportedProtocols_ = ProtocolType::TYPE_CAST_PLUS_STREAM;
    deviceInfo.hiPlayDeviceInfo_.castMode_ = 99;
    outputDeviceInfo.deviceInfos_.push_back(deviceInfo);
    SessionToken sessionToken;
    sessionToken.sessionId = "pcmCastSession";
    sessionToken.uid = 4321;
    int32_t castMode = pcmCastSession->PrepareCastDeviceInfo(outputDeviceInfo, sessionToken, true);
    EXPECT_EQ(castMode, HiPlayCastMode::DEVICE_LEVEL);
    EXPECT_EQ(pcmCastSession->GetCastMode(), 99);
    EXPECT_EQ(pcmCastSession->GetUid(), 0);
#endif
    EXPECT_NE(g_AVSessionService, nullptr);
}

/**
 * @tc.name: PcmCastSessionPrepareCastDeviceInfo002
 * @tc.desc: Test PrepareCastDeviceInfo sets DEVICE_LEVEL castMode and uid 0 when isScreen false and device level
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
static HWTEST_F(PcmCastSessionTest, PcmCastSessionPrepareCastDeviceInfo002, TestSize.Level0)
{
    CHECK_AND_RETURN(g_AVSessionService != nullptr);
#ifdef CASTPLUS_CAST_ENGINE_ENABLE
    shared_ptr<PcmCastSession> pcmCastSession = std::make_shared<PcmCastSession>();
    OutputDeviceInfo outputDeviceInfo;
    DeviceInfo deviceInfo;
    deviceInfo.deviceId_ = "testDeviceId";
    deviceInfo.supportedProtocols_ = ProtocolType::TYPE_CAST_PLUS_AUDIO;
    deviceInfo.hiPlayDeviceInfo_.castMode_ = 99;
    outputDeviceInfo.deviceInfos_.push_back(deviceInfo);
    SessionToken sessionToken;
    sessionToken.sessionId = "pcmCastSession";
    sessionToken.uid = 4321;
    int32_t castMode = pcmCastSession->PrepareCastDeviceInfo(outputDeviceInfo, sessionToken, false);
    EXPECT_EQ(castMode, HiPlayCastMode::DEVICE_LEVEL);
    EXPECT_EQ(pcmCastSession->GetCastMode(), HiPlayCastMode::DEVICE_LEVEL);
    EXPECT_EQ(pcmCastSession->GetUid(), 0);
#endif
    EXPECT_NE(g_AVSessionService, nullptr);
}

/**
 * @tc.name: PcmCastSessionSubStartCast001
 * @tc.desc: Test PcmCastSession::SubStartCast with valid outputDeviceInfo
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
static HWTEST_F(PcmCastSessionTest, PcmCastSessionSubStartCast001, TestSize.Level0)
{
    CHECK_AND_RETURN(g_AVSessionService != nullptr);
#ifdef CASTPLUS_CAST_ENGINE_ENABLE
    shared_ptr<PcmCastSession> pcmCastSession = std::make_shared<PcmCastSession>();
    OutputDeviceInfo outputDeviceInfo;
    DeviceInfo deviceInfo;
    deviceInfo.deviceId_ = "testDeviceId";
    deviceInfo.castCategory_ = AVCastCategory::CATEGORY_LOCAL;
    outputDeviceInfo.deviceInfos_.push_back(deviceInfo);
    std::pair<std::string, std::string> serviceNameStatePair;
    SessionToken sessionToken;
    sessionToken.sessionId = "testSessionId";
    int32_t ret = pcmCastSession->SubStartCast(outputDeviceInfo, serviceNameStatePair, sessionToken);
    pcmCastSession->DestroyTask();
    EXPECT_NE(ret, AVSESSION_SUCCESS);
#endif
    EXPECT_NE(g_AVSessionService, nullptr);
}

/**
 * @tc.name: PcmCastSessionSubStartCast002
 * @tc.desc: Test PcmCastSession::SubStartCast with empty outputDeviceInfo
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
static HWTEST_F(PcmCastSessionTest, PcmCastSessionSubStartCast002, TestSize.Level0)
{
    CHECK_AND_RETURN(g_AVSessionService != nullptr);
#ifdef CASTPLUS_CAST_ENGINE_ENABLE
    shared_ptr<PcmCastSession> pcmCastSession = std::make_shared<PcmCastSession>();
    OutputDeviceInfo outputDeviceInfo;
    std::pair<std::string, std::string> serviceNameStatePair;
    SessionToken sessionToken;
    int32_t ret = pcmCastSession->SubStartCast(outputDeviceInfo, serviceNameStatePair, sessionToken);
    pcmCastSession->DestroyTask();
    EXPECT_NE(ret, AVSESSION_SUCCESS);
#endif
    EXPECT_NE(g_AVSessionService, nullptr);
}

/**
 * @tc.name: PcmCastSessionSubStartCast003
 * @tc.desc: Test PcmCastSession::SubStartCast without session
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
static HWTEST_F(PcmCastSessionTest, PcmCastSessionSubStartCast003, TestSize.Level0)
{
    CHECK_AND_RETURN(g_AVSessionService != nullptr);
#ifdef CASTPLUS_CAST_ENGINE_ENABLE
    shared_ptr<PcmCastSession> pcmCastSession = std::make_shared<PcmCastSession>();
    OutputDeviceInfo outputDeviceInfo;
    DeviceInfo deviceInfo;
    deviceInfo.deviceId_ = "testDeviceId";
    deviceInfo.castCategory_ = AVCastCategory::CATEGORY_LOCAL;
    outputDeviceInfo.deviceInfos_.push_back(deviceInfo);
    std::pair<std::string, std::string> serviceNameStatePair;
    SessionToken sessionToken;
    sessionToken.sessionId = "hiplayDefault";
    pcmCastSession->tempDeviceInfo_.hiPlayDeviceInfo_.castMode_ = HiPlayCastMode::APP_LEVEL;
    int32_t ret = pcmCastSession->SubStartCast(outputDeviceInfo, serviceNameStatePair, sessionToken);
    pcmCastSession->DestroyTask();
    EXPECT_NE(ret, AVSESSION_SUCCESS);
#endif
    EXPECT_NE(g_AVSessionService, nullptr);
}


/**
 * @tc.name: PcmCastSessionHandleTimerByCastState001
 * @tc.desc: Test PcmCastSession::HandleTimerByCastState with speaker scence
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
static HWTEST_F(PcmCastSessionTest, PcmCastSessionHandleTimerByCastState001, TestSize.Level0)
{
    CHECK_AND_RETURN(g_AVSessionService != nullptr);
#ifdef CASTPLUS_CAST_ENGINE_ENABLE
    shared_ptr<PcmCastSession> pcmCastSession = std::make_shared<PcmCastSession>();
    pcmCastSession->castScence_ = PcmCastSession::SPEAKER_CAST;
    pcmCastSession->scheduleTask_ = nullptr;
    pcmCastSession->HandleTimerByCastState(static_cast<int32_t>(CastEngine::DeviceState::CONNECTED));
    EXPECT_EQ(pcmCastSession->scheduleTask_, nullptr);
    pcmCastSession->HandleTimerByCastStateForSpeaker(static_cast<int32_t>(CastEngine::DeviceState::STREAM));
    EXPECT_NE(pcmCastSession->scheduleTask_, nullptr);
    pcmCastSession->HandleTimerByCastStateForSpeaker(static_cast<int32_t>(CastEngine::DeviceState::DISCONNECTED));
    EXPECT_EQ(pcmCastSession->scheduleTask_, nullptr);
#endif
    EXPECT_NE(g_AVSessionService, nullptr);
}

/**
 * @tc.name: PcmCastSessionHandleTimerByCastState002
 * @tc.desc: Test PcmCastSession::HandleTimerByCastState with screen scence
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
static HWTEST_F(PcmCastSessionTest, PcmCastSessionHandleTimerByCastState002, TestSize.Level0)
{
    CHECK_AND_RETURN(g_AVSessionService != nullptr);
#ifdef CASTPLUS_CAST_ENGINE_ENABLE
    shared_ptr<PcmCastSession> pcmCastSession = std::make_shared<PcmCastSession>();
    pcmCastSession->castScence_ = PcmCastSession::SCREEN_CAST;
    pcmCastSession->scheduleTask_ = nullptr;
    pcmCastSession->HandleTimerByCastState(static_cast<int32_t>(CastEngine::DeviceState::CONNECTED));
    EXPECT_NE(pcmCastSession->scheduleTask_, nullptr);
    pcmCastSession->scheduleTask_->timerInfo_->OnTrigger();
    pcmCastSession->HandleTimerByCastStateForScreen(static_cast<int32_t>(CastEngine::DeviceState::STREAM));
    EXPECT_NE(pcmCastSession->scheduleTask_, nullptr);
    pcmCastSession->HandleTimerByCastStateForScreen(static_cast<int32_t>(CastEngine::DeviceState::PLAYING));
    EXPECT_NE(pcmCastSession->scheduleTask_, nullptr);
    pcmCastSession->HandleTimerByCastStateForScreen(static_cast<int32_t>(CastEngine::DeviceState::DISCONNECTED));
    EXPECT_EQ(pcmCastSession->scheduleTask_, nullptr);
    pcmCastSession->HandleTimerByCastStateForScreen(static_cast<int32_t>(CastEngine::DeviceState::CONNECTING));
    EXPECT_EQ(pcmCastSession->scheduleTask_, nullptr);
    pcmCastSession->HandleTimerByCastStateForScreen(static_cast<int32_t>(CastEngine::DeviceState::STREAM));
    EXPECT_EQ(pcmCastSession->scheduleTask_, nullptr);
#endif
    EXPECT_NE(g_AVSessionService, nullptr);
}

/*
 * @tc.name: BypassCommandParams001
 * @tc.desc: Test BypassCommandParams
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
static HWTEST_F(PcmCastSessionTest, BypassCommandParams001, TestSize.Level0)
{
    CHECK_AND_RETURN(g_AVSessionService != nullptr);
#ifdef CASTPLUS_CAST_ENGINE_ENABLE
    shared_ptr<PcmCastSession> pcmCastSession = std::make_shared<PcmCastSession>();
    OHOS::AAFwk::WantParams commandArgs;
    commandArgs.SetParam("command_type", OHOS::AAFwk::String::Box("BYPASS_TO_CAST"));
    OHOS::AAFwk::WantParams commandBody;
    commandBody.SetParam("test", OHOS::AAFwk::String::Box("test001"));
    commandArgs.SetParam("command_body", OHOS::AAFwk::WantParamWrapper::Box(commandBody));
    pcmCastSession->BypassCommandParams(commandArgs);
#endif
    EXPECT_NE(g_AVSessionService, nullptr);
}

/*
 * @tc.name: QueryCommandParams001
 * @tc.desc: Test QueryCommandParams
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
static HWTEST_F(PcmCastSessionTest, QueryCommandParams001, TestSize.Level0)
{
    CHECK_AND_RETURN(g_AVSessionService != nullptr);
#ifdef CASTPLUS_CAST_ENGINE_ENABLE
    shared_ptr<PcmCastSession> pcmCastSession = std::make_shared<PcmCastSession>();
    OHOS::AAFwk::WantParams commandArgs;
    commandArgs.SetParam("command_type", OHOS::AAFwk::String::Box("QUERY_TO_CAST"));
    OHOS::AAFwk::WantParams commandBody;
    commandBody.SetParam("test", OHOS::AAFwk::String::Box("test001"));
    commandArgs.SetParam("command_body", OHOS::AAFwk::WantParamWrapper::Box(commandBody));
    pcmCastSession->QueryCommandParams(commandArgs);
#endif
    EXPECT_NE(g_AVSessionService, nullptr);
}

/*
 * @tc.name: ControlCommandParams001
 * @tc.desc: Test ControlCommandParams
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
static HWTEST_F(PcmCastSessionTest, ControlCommandParams001, TestSize.Level0)
{
    CHECK_AND_RETURN(g_AVSessionService != nullptr);
#ifdef CASTPLUS_CAST_ENGINE_ENABLE
    shared_ptr<PcmCastSession> pcmCastSession = std::make_shared<PcmCastSession>();
    OHOS::AAFwk::WantParams commandArgs;
    OHOS::AAFwk::WantParams commandBody;
    commandBody.SetParam("test", OHOS::AAFwk::String::Box("test001"));
    commandArgs.SetParam("command_body", OHOS::AAFwk::WantParamWrapper::Box(commandBody));
    commandArgs.SetParam("command_type", OHOS::AAFwk::String::Box("CREATE_STREAM_PLAYER"));
    pcmCastSession->ControlCommandParams(commandArgs);

    commandArgs.SetParam("command_type", OHOS::AAFwk::String::Box("RELEASE_STREAM_PLAYER"));
    pcmCastSession->ControlCommandParams(commandArgs);

    commandArgs.SetParam("command_type", OHOS::AAFwk::String::Box("CHANGE_SCREEN_MODE"));
    pcmCastSession->ControlCommandParams(commandArgs);
#endif
    EXPECT_NE(g_AVSessionService, nullptr);
}

/*
 * @tc.name: QueryData001
 * @tc.desc: Test QueryData
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
static HWTEST_F(PcmCastSessionTest, QueryData001, TestSize.Level0)
{
    CHECK_AND_RETURN(g_AVSessionService != nullptr);
#ifdef CASTPLUS_CAST_ENGINE_ENABLE
    shared_ptr<PcmCastSession> pcmCastSession = std::make_shared<PcmCastSession>();
    OHOS::AAFwk::WantParams commandBody;
    commandBody.SetParam("KEY", OHOS::AAFwk::String::Box("CAST_SESSION_ID"));
    pcmCastSession->QueryData(commandBody);
#endif
    EXPECT_NE(g_AVSessionService, nullptr);
}

/*
 * @tc.name: CreateExtraInfo001
 * @tc.desc: Test CreateExtraInfo
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
static HWTEST_F(PcmCastSessionTest, CreateExtraInfo001, TestSize.Level0)
{
    CHECK_AND_RETURN(g_AVSessionService != nullptr);
#ifdef CASTPLUS_CAST_ENGINE_ENABLE
    shared_ptr<PcmCastSession> pcmCastSession = std::make_shared<PcmCastSession>();
    pcmCastSession->CreateExtraInfo("SPEAKER", "default");
    pcmCastSession->CreateExtraInfo("TV", "default");
    pcmCastSession->CreateExtraInfo("TV", "hotel");
#endif
    EXPECT_NE(g_AVSessionService, nullptr);
}

/*
 * @tc.name: CreateStreamPlayer001
 * @tc.desc: Test CreateStreamPlayer
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
static HWTEST_F(PcmCastSessionTest, CreateStreamPlayer001, TestSize.Level0)
{
    CHECK_AND_RETURN(g_AVSessionService != nullptr);
#ifdef CASTPLUS_CAST_ENGINE_ENABLE
    shared_ptr<PcmCastSession> pcmCastSession = std::make_shared<PcmCastSession>();
    OHOS::AAFwk::WantParams commandBody;
    pcmCastSession->CreateStreamPlayer(commandBody);
    DeviceInfo deviceInfo;
    pcmCastSession->OnCastStateChange(6, deviceInfo, false, 0);
    pcmCastSession->CreateStreamPlayer(commandBody);
#endif
    EXPECT_NE(g_AVSessionService, nullptr);
}

} // AVSession
} // OHOS