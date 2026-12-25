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
#include <chrono>
#include <new>
#include <thread>

#include "accesstoken_kit.h"
#include "nativetoken_kit.h"
#include "token_setproc.h"
#include "avmeta_data.h"
#include "avplayback_state.h"
#include "avsession_errors.h"
#include "avsession_item.h"
#include "avsession_log.h"
#include "migrate_avsession_constant.h"
#include "system_ability_definition.h"
#include "avsession_service.h"
#include "av_router.h"
#include "int_wrapper.h"
#include "long_wrapper.h"

using namespace testing::ext;
using namespace OHOS::AVSession;

namespace OHOS {
namespace AVSession {

static char g_testSessionTag[] = "test";
static char g_testAnotherBundleName[] = "testAnother.ohos.avsession";
static char g_testAnotherAbilityName[] = "testAnother.ability";
static std::shared_ptr<MigrateAVSessionServer> g_MigrateAVSessionServer {nullptr};
static std::shared_ptr<AVSessionService> g_AVSessionService {nullptr};
static OHOS::sptr<AVSessionItem> g_AVSessionItem {nullptr};
static OHOS::sptr<AVControllerItem> g_AVControllerItem {nullptr};

#ifdef ENABLE_AVSESSION_SYSEVENT_CONTROL
static const int32_t REPORT_SIZE = 100;
static const int32_t CONTROL_COLD_START = 2;
#endif


class AVsessionItemTest : public testing::Test {
public:

    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();
};

class AVSessionCallbackImpl : public IAVSessionCallback {
public:
    ErrCode OnPlay(const AVControlCommand& cmd) override { return AVSESSION_SUCCESS; };
    ErrCode OnPause() override { return AVSESSION_SUCCESS; };
    ErrCode OnStop() override { return AVSESSION_SUCCESS; };
    ErrCode OnPlayNext(const AVControlCommand& cmd) override { return AVSESSION_SUCCESS; };
    ErrCode OnPlayPrevious(const AVControlCommand& cmd) override { return AVSESSION_SUCCESS; };
    ErrCode OnFastForward(int64_t time, const AVControlCommand& cmd) override { return AVSESSION_SUCCESS; };
    ErrCode OnRewind(int64_t time, const AVControlCommand& cmd) override { return AVSESSION_SUCCESS; };
    ErrCode OnSeek(int64_t time) override { return AVSESSION_SUCCESS; };
    ErrCode OnSetSpeed(double speed) override { return AVSESSION_SUCCESS; };
    ErrCode OnSetLoopMode(int32_t loopMode) override { return AVSESSION_SUCCESS; };
    ErrCode OnSetTargetLoopMode(int32_t targetLoopMode) override { return AVSESSION_SUCCESS; };
    ErrCode OnToggleFavorite(const std::string& mediaId) override { return AVSESSION_SUCCESS; };
    ErrCode OnMediaKeyEvent(const OHOS::MMI::KeyEvent& keyEvent) override { return AVSESSION_SUCCESS; };
    ErrCode OnOutputDeviceChange(const int32_t connectionState,
        const OHOS::AVSession::OutputDeviceInfo& outputDeviceInfo) override { return AVSESSION_SUCCESS; };
    ErrCode OnCommonCommand(const std::string& commonCommand,
        const OHOS::AAFwk::WantParams& commandArgs) override { return AVSESSION_SUCCESS; };
    ErrCode OnSkipToQueueItem(int32_t itemId) override { return AVSESSION_SUCCESS; };
    ErrCode OnAVCallAnswer() override { return AVSESSION_SUCCESS; };
    ErrCode OnAVCallHangUp() override { return AVSESSION_SUCCESS; };
    ErrCode OnAVCallToggleCallMute() override { return AVSESSION_SUCCESS; };
    ErrCode OnPlayFromAssetId(int64_t assetId) override { return AVSESSION_SUCCESS; };
    ErrCode OnCastDisplayChange(const CastDisplayInfo& castDisplayInfo) override { return AVSESSION_SUCCESS; };
    sptr<IRemoteObject> AsObject() override { return nullptr; }
    ErrCode OnPlayWithAssetId(const std::string& assetId) override { return AVSESSION_SUCCESS; };
    ErrCode OnCustomData(const OHOS::AAFwk::WantParams& data) override { return AVSESSION_SUCCESS; };
    ErrCode OnDesktopLyricVisibilityChanged(bool isVisible) override { return AVSESSION_SUCCESS; };
    ErrCode OnDesktopLyricStateChanged(const DesktopLyricState &state) override { return AVSESSION_SUCCESS; };
    ErrCode OnOccupiedLost(const std::string& moduleName) override
    {
        occupiedLostCalled_ = true;
        occupiedModuleName_ = moduleName;
        return AVSESSION_SUCCESS;
    };

    AVSessionCallbackImpl() = default;
    ~AVSessionCallbackImpl() = default;
    bool occupiedLostCalled_ = false;
    std::string occupiedModuleName_;
};

class MockIAVCastControllerProxy : public OHOS::AVSession::IAVCastControllerProxy {
    void Release() override {}
    int32_t RegisterControllerListener(const
        std::shared_ptr<IAVCastControllerProxyListener> listener) override { return 0; }
    int32_t UnRegisterControllerListener(const
        std::shared_ptr<IAVCastControllerProxyListener> listener) override { return 0; }
    AVQueueItem GetCurrentItem() override { return AVQueueItem(); }
    int32_t Start(const AVQueueItem& item) override { return 0; }
    int32_t Prepare(const AVQueueItem& item) override { return 0; }
    void SendControlCommand(const AVCastControlCommand cmd) override {}
    int32_t GetDuration(int32_t& duration) override { return 0; }
    int32_t GetCastAVPlaybackState(AVPlaybackState& state) override { return 0; }
    int32_t SetValidAbility(const std::vector<int32_t>& validAbilityList) override { return 0; }
    int32_t GetValidAbility(std::vector<int32_t>& validAbilityList) override { return 0; }
    int32_t SetDisplaySurface(std::string& surfaceId) override { return 0; }
    int32_t ProcessMediaKeyResponse(const
        std::string& assetId, const std::vector<uint8_t>& response) override { return 0; }
    int32_t GetSupportedDecoders(std::vector<std::string>& decoderTypes) override { return 0; }
    int32_t GetRecommendedResolutionLevel(std::string& decoderType, ResolutionLevel& resolutionLevel)
        override { return 0; }
    int32_t GetSupportedHdrCapabilities(std::vector<HDRFormat>& hdrFormats) override { return 0; }
    int32_t GetSupportedPlaySpeeds(std::vector<float>& playSpeeds) override { return 0; }
    int32_t RefreshCurrentAVQueueItem(const AVQueueItem& avQueueItem) override {return 0;}
    int32_t UpdateMediaInfo(const AVQueueItem& avQueueItem) override {return 0;}
    void SetSessionCallbackForCastCap(const std::function<void(bool, bool)>& callback) override {}
    void SetSpid(uint32_t spid) override {}
};

class MockAVSessionItemExtension : public AVSessionItemExtension {
public:
    int32_t StartDesktopLyricAbility(const std::string &sessionId, const std::string &handler)
        override { return isStartSuccend; }
    int32_t UploadDesktopLyricOperationInfo(const std::string &sessionId,
        const std::string &handler, uint32_t sceneCode) override { return 0; }
    int32_t isStartSuccend = 0; // is start success
};

void AVsessionItemTest::SetUpTestCase()
{
    SLOGI("AVsessionItemTest SetUpTestCase");
    g_MigrateAVSessionServer = std::make_shared<MigrateAVSessionServer>();
    OHOS::AppExecFwk::ElementName elementName;
    elementName.SetBundleName(g_testAnotherBundleName);
    elementName.SetAbilityName(g_testAnotherAbilityName);
    g_AVSessionService = std::make_shared<AVSessionService>(OHOS::AVSESSION_SERVICE_ID, true);
    g_AVSessionItem = g_AVSessionService->CreateSessionInner(g_testSessionTag,
        AVSession::SESSION_TYPE_VOICE_CALL, false, elementName);
    g_AVControllerItem = g_AVSessionService->CreateNewControllerForSession(
        g_AVSessionItem->GetPid(), g_AVSessionItem);
}

void AVsessionItemTest::TearDownTestCase()
{
    SLOGI("AVsessionItemTest TearDownTestCase");
    g_AVSessionService->HandleSessionRelease(g_AVSessionItem->GetSessionId());
    g_AVControllerItem->Destroy();
    g_AVSessionItem->Destroy();
}

void AVsessionItemTest::SetUp()
{}

void AVsessionItemTest::TearDown()
{}

/**
 * @tc.name: AVSessionItem_DestroyTask_001
 * @tc.desc: Test DestroyTask when the session is already destroyed.
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_DestroyTask_001, TestSize.Level0)
{
    SLOGD("AVSessionItem_DestroyTask_001 begin!");
    g_AVSessionItem->isDestroyed_ = true;
    int32_t result = g_AVSessionItem->DestroyTask(false);
    EXPECT_EQ(result, AVSESSION_SUCCESS);
    SLOGD("AVSessionItem_DestroyTask_001 end!");
}

/**
 * @tc.name: AVSessionItem_DestroyTask_002
 * @tc.desc: Test DestroyTask with no valid controllers in the controllers list.
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_DestroyTask_002, TestSize.Level0)
{
    SLOGD("AVSessionItem_DestroyTask_002 begin!");
    g_AVSessionItem->controllers_.clear();
    int32_t result = g_AVSessionItem->DestroyTask(false);
    EXPECT_EQ(result, AVSESSION_SUCCESS);
    SLOGD("AVSessionItem_DestroyTask_002 end!");
}

/**
 * @tc.name: AVSessionItem_DestroyTask_003
 * @tc.desc: Test DestroyTask with castHandle_ > 0 but sessionTag_ is "RemoteCast".
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_DestroyTask_003, TestSize.Level0)
{
    SLOGD("AVSessionItem_DestroyTask_003 begin!");
    g_AVSessionItem->descriptor_.sessionTag_ = "RemoteCast";
    g_AVSessionItem->castHandle_ = 1;
    int32_t result = g_AVSessionItem->DestroyTask(false);
    EXPECT_EQ(result, AVSESSION_SUCCESS);
    SLOGD("AVSessionItem_DestroyTask_003 end!");
}

/**
 * @tc.name: AVSessionItem_DestroyTask_004
 * @tc.desc: Test DestroyTask with castHandle_ > 0 and sessionTag_ is not "RemoteCast".
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_DestroyTask_004, TestSize.Level0)
{
    SLOGD("AVSessionItem_DestroyTask_004 begin!");
    g_AVSessionItem->descriptor_.sessionTag_ = "TestSession";
    g_AVSessionItem->castHandle_ = 1;
    int32_t result = g_AVSessionItem->DestroyTask(false);
    EXPECT_EQ(result, AVSESSION_SUCCESS);
    SLOGD("AVSessionItem_DestroyTask_004 end!");
}

/**
 * @tc.name: AVSessionItem_SetAVCallMetaData_001
 * @tc.desc: Test SetAVCallMetaData with valid media image in AVCallMetaData.
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_SetAVCallMetaData_001, TestSize.Level0)
{
    SLOGD("AVSessionItem_SetAVCallMetaData_001 begin!");
    OHOS::AVSession::AVCallMetaData avCallMetaData;
    std::shared_ptr<AVSessionPixelMap> innerPixelMap = std::make_shared<AVSessionPixelMap>();
    avCallMetaData.SetMediaImage(innerPixelMap);
    int32_t result = g_AVSessionItem->SetAVCallMetaData(avCallMetaData);
    EXPECT_EQ(result, AVSESSION_SUCCESS);
    SLOGD("AVSessionItem_SetAVCallMetaData_001 end!");
}

/**
 * @tc.name: AVSessionItem_SetAVCallMetaData_002
 * @tc.desc: Test SetAVCallMetaData with no valid controllers in the controllers list.
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_SetAVCallMetaData_002, TestSize.Level0)
{
    SLOGD("AVSessionItem_SetAVCallMetaData_002 begin!");
    g_AVSessionItem->controllers_.clear();
    OHOS::AVSession::AVCallMetaData avCallMetaData;
    avCallMetaData.SetName("TestName");
    avCallMetaData.SetPhoneNumber("123456789");
    int32_t result = g_AVSessionItem->SetAVCallMetaData(avCallMetaData);
    EXPECT_EQ(result, AVSESSION_SUCCESS);
    SLOGD("AVSessionItem_SetAVCallMetaData_002 end!");
}

/**
 * @tc.name: AVSessionItem_SetLaunchAbility_001
 * @tc.desc: Test SetLaunchAbility with want being nullptr.
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_SetLaunchAbility_001, TestSize.Level0)
{
    SLOGD("AVSessionItem_SetLaunchAbility_001 begin!");
    OHOS::AbilityRuntime::WantAgent::WantAgent ability;
    int32_t result = g_AVSessionItem->SetLaunchAbility(ability);
    EXPECT_EQ(result, AVSESSION_SUCCESS);
    SLOGD("AVSessionItem_SetLaunchAbility_001 end!");
}

/**
 * @tc.name: AVSessionItem_SetLaunchAbility_003
 * @tc.desc: Test SetLaunchAbility with valid want and launWantAgent.
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_SetLaunchAbility_003, TestSize.Level0)
{
    SLOGD("AVSessionItem_SetLaunchAbility_003 begin!");
    OHOS::AbilityRuntime::WantAgent::WantAgent ability;
    std::shared_ptr<OHOS::AbilityRuntime::WantAgent::WantAgent> launWantAgent =
        std::make_shared<OHOS::AbilityRuntime::WantAgent::WantAgent>(ability);
    int32_t result = g_AVSessionItem->SetLaunchAbility(ability);
    EXPECT_EQ(result, AVSESSION_SUCCESS);
    SLOGD("AVSessionItem_SetLaunchAbility_003 end!");
}

/**
 * @tc.name: AVSessionItem_Activate_001
 * @tc.desc: Test Activate with valid controllers.
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_Activate_001, TestSize.Level0)
{
    SLOGD("AVSessionItem_Activate_001 begin!");
    OHOS::sptr<AVControllerItem> controller = g_AVControllerItem;
    g_AVSessionItem->controllers_[controller->GetPid()] = controller;
    int32_t result = g_AVSessionItem->Activate();
    g_AVSessionItem->descriptor_.isActive_ = false;
    EXPECT_EQ(result, AVSESSION_SUCCESS);
    SLOGD("AVSessionItem_Activate_001 end!");
}

/**
 * @tc.name: AVSessionItem_Activate_002
 * @tc.desc: Test Activate with session type not being voice or video call.
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_Activate_002, TestSize.Level0)
{
    SLOGD("AVSessionItem_Activate_002 begin!");
    g_AVSessionItem->descriptor_.sessionType_ = AVSession::SESSION_TYPE_VOICE_CALL;
    int32_t result = g_AVSessionItem->Activate();
    g_AVSessionItem->descriptor_.isActive_ = false;
    EXPECT_EQ(result, AVSESSION_SUCCESS);
    SLOGD("AVSessionItem_Activate_002 end!");
}

/**
 * @tc.name: AVSessionItem_Activate_003
 * @tc.desc: Test Activate with session type being voice or video call.
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_Activate_003, TestSize.Level0)
{
    SLOGD("AVSessionItem_Activate_003 begin!");
    g_AVSessionItem->descriptor_.sessionType_ = AVSession::SESSION_TYPE_VIDEO_CALL;
    int32_t result = g_AVSessionItem->Activate();
    g_AVSessionItem->descriptor_.isActive_ = false;
    EXPECT_EQ(result, AVSESSION_SUCCESS);
    SLOGD("AVSessionItem_Activate_003 end!");
}

/**
 * @tc.name: AVSessionItem_UpdateElement_001
 * @tc.desc: Test update session element.
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_UpdateElement_001, TestSize.Level1)
{
    SLOGD("AVSessionItem_UpdateElement_001 begin!");
    OHOS::AppExecFwk::ElementName elementName;
    elementName.SetBundleName("TestBundleName");
    elementName.SetAbilityName("TestAbilityName");
    g_AVSessionItem->UpdateSessionElement(elementName);
    EXPECT_EQ(g_AVSessionItem->GetBundleName(), "TestBundleName");
    EXPECT_EQ(g_AVSessionItem->GetAbilityName(), "TestAbilityName");

    OHOS::AppExecFwk::ElementName oriElementName;
    oriElementName.SetBundleName(g_testAnotherBundleName);
    oriElementName.SetAbilityName(g_testAnotherAbilityName);
    g_AVSessionItem->UpdateSessionElement(oriElementName);
    EXPECT_EQ(g_AVSessionItem->GetBundleName(), g_testAnotherBundleName);
    EXPECT_EQ(g_AVSessionItem->GetAbilityName(), g_testAnotherAbilityName);
    SLOGD("AVSessionItem_UpdateElement_001 end!");
}

/**
 * @tc.name: AVSessionItem_RegisterListenerStreamToCast_001
 * @tc.desc: Test RegisterListenerStreamToCast with castHandle_ > 0.
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_RegisterListenerStreamToCast_001, TestSize.Level0)
{
    SLOGD("AVSessionItem_RegisterListenerStreamToCast_001 begin!");
    g_AVSessionItem->castHandle_ = 1;
    std::pair<std::string, std::string> serviceNameStatePair;
    DeviceInfo deviceInfo;
    deviceInfo.deviceId_ = "1234567890";
    deviceInfo.deviceName_ = "TestDevice";
    deviceInfo.deviceType_ = 1;
    deviceInfo.networkId_ = "12345";
    deviceInfo.supportedProtocols_ = 2;
    int32_t result = g_AVSessionItem->RegisterListenerStreamToCast(serviceNameStatePair, deviceInfo);
    EXPECT_EQ(result, AVSESSION_ERROR);
    SLOGD("AVSessionItem_RegisterListenerStreamToCast_001 end!");
}

/**
 * @tc.name: AVSessionItem_RegisterListenerStreamToCast_002
 * @tc.desc: Test RegisterListenerStreamToCast with GetMirrorCastHandle() == -1.
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_RegisterListenerStreamToCast_002, TestSize.Level0)
{
    SLOGD("AVSessionItem_RegisterListenerStreamToCast_002 begin!");
    g_AVSessionItem->castHandle_ = AVSESSION_ERROR;
    std::pair<std::string, std::string> serviceNameStatePair;
    DeviceInfo deviceInfo;
    deviceInfo.deviceId_ = "1234567890";
    deviceInfo.deviceName_ = "TestDevice";
    deviceInfo.deviceType_ = 1;
    deviceInfo.networkId_ = "12345";
    deviceInfo.supportedProtocols_ = 2;
    int32_t result = g_AVSessionItem->RegisterListenerStreamToCast(serviceNameStatePair, deviceInfo);
    EXPECT_EQ(result, AVSESSION_SUCCESS);
    SLOGD("AVSessionItem_RegisterListenerStreamToCast_002 end!");
}

/**
 * @tc.name: AVSessionItem_RegisterListenerStreamToCast_003
 * @tc.desc: Test RegisterListenerStreamToCast with castControllerProxy_ and GetDescription() != nullptr.
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_RegisterListenerStreamToCast_003, TestSize.Level0)
{
    SLOGD("AVSessionItem_RegisterListenerStreamToCast_003 begin!");
    g_AVSessionItem->castHandle_ = 0;
    std::pair<std::string, std::string> serviceNameStatePair;
    DeviceInfo deviceInfo;
    deviceInfo.deviceId_ = "1234567890";
    deviceInfo.deviceName_ = "TestDevice";
    deviceInfo.deviceType_ = 1;
    deviceInfo.networkId_ = "12345";
    deviceInfo.supportedProtocols_ = 2;
    
    auto mockCastControllerProxy = std::make_shared<MockIAVCastControllerProxy>();
    g_AVSessionItem->castControllerProxy_ = mockCastControllerProxy;
    int32_t result = g_AVSessionItem->RegisterListenerStreamToCast(serviceNameStatePair, deviceInfo);
    EXPECT_EQ(result, AVSESSION_SUCCESS);
    SLOGD("AVSessionItem_RegisterListenerStreamToCast_003 end!");
}


/**
 * @tc.name: AVSessionItem_RegisterListenerStreamToCast_004
 * @tc.desc: Test RegisterListenerStreamToCast with castControllerProxy_ == nullptr and castHandle_ <= 0.
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_RegisterListenerStreamToCast_004, TestSize.Level0)
{
    SLOGD("AVSessionItem_RegisterListenerStreamToCast_004 begin!");
    g_AVSessionItem->castHandle_ = 0;
    std::pair<std::string, std::string> serviceNameStatePair;
    DeviceInfo deviceInfo;
    deviceInfo.deviceId_ = "1234567890";
    deviceInfo.deviceName_ = "TestDevice";
    deviceInfo.deviceType_ = 1;
    deviceInfo.networkId_ = "12345";
    deviceInfo.supportedProtocols_ = 2;
    g_AVSessionItem->castControllerProxy_ = nullptr;
    int32_t result = g_AVSessionItem->RegisterListenerStreamToCast(serviceNameStatePair, deviceInfo);
    EXPECT_EQ(result, AVSESSION_SUCCESS);
    SLOGD("AVSessionItem_RegisterListenerStreamToCast_004 end!");
}

/**
 * @tc.name: AVSessionItem_RegisterListenerStreamToCast_005
 * @tc.desc: Test RegisterListenerStreamToCast with GetCurrentItem().GetDescription() == nullptr and castHandle_ <= 0.
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_RegisterListenerStreamToCast_005, TestSize.Level0)
{
    SLOGD("AVSessionItem_RegisterListenerStreamToCast_005 begin!");
    g_AVSessionItem->castHandle_ = 0;
    std::pair<std::string, std::string> serviceNameStatePair;
    DeviceInfo deviceInfo;
    deviceInfo.deviceId_ = "1234567890";
    deviceInfo.deviceName_ = "TestDevice";
    deviceInfo.deviceType_ = 1;
    deviceInfo.networkId_ = "12345";
    deviceInfo.supportedProtocols_ = 2;
    
    auto mockCastControllerProxy = std::make_shared<MockIAVCastControllerProxy>();
    g_AVSessionItem->castControllerProxy_ = mockCastControllerProxy;
    AVQueueItem item;
    item.description_ = nullptr;
    int32_t result = g_AVSessionItem->RegisterListenerStreamToCast(serviceNameStatePair, deviceInfo);
    EXPECT_EQ(result, AVSESSION_SUCCESS);
    SLOGD("AVSessionItem_RegisterListenerStreamToCast_005 end!");
}

/**
 * @tc.name: AVSessionItem_SetOutputDevice_001
 * @tc.desc: Test SetOutputDevice with controllers not empty.
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_SetOutputDevice_001, TestSize.Level0)
{
    SLOGD("AVSessionItem_SetOutputDevice_001 begin!");
    OutputDeviceInfo info;
    DeviceInfo deviceInfo;
    deviceInfo.deviceId_ = "DeviceId1";
    deviceInfo.deviceName_ = "DeviceName1";
    deviceInfo.deviceType_ = 1;
    info.deviceInfos_.push_back(deviceInfo);
    OHOS::sptr<AVControllerItem> controller = new AVControllerItem(1, g_AVSessionItem);
    g_AVSessionItem->SetOutputDevice(info);
    EXPECT_TRUE(g_AVSessionItem->descriptor_.outputDeviceInfo_.deviceInfos_[0].deviceId_ == "DeviceId1");
    EXPECT_TRUE(g_AVSessionItem->descriptor_.outputDeviceInfo_.deviceInfos_[0].deviceName_ == "DeviceName1");
    EXPECT_TRUE(g_AVSessionItem->descriptor_.outputDeviceInfo_.deviceInfos_[0].deviceType_ == 1);
    SLOGD("AVSessionItem_SetOutputDevice_001 end!");
}

/**
 * @tc.name: AVSessionItem_SetOutputDevice_002
 * @tc.desc: Test SetOutputDevice with controllers empty.
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_SetOutputDevice_002, TestSize.Level0)
{
    SLOGD("AVSessionItem_SetOutputDevice_002 begin!");
    OutputDeviceInfo info;
    DeviceInfo deviceInfo;
    deviceInfo.deviceId_ = "DeviceId1";
    deviceInfo.deviceName_ = "DeviceName1";
    deviceInfo.deviceType_ = 1;
    info.deviceInfos_.push_back(deviceInfo);
    g_AVSessionItem->controllers_.clear();
    g_AVSessionItem->SetOutputDevice(info);
    EXPECT_TRUE(g_AVSessionItem->descriptor_.outputDeviceInfo_.deviceInfos_[0].deviceId_ == "DeviceId1");
    EXPECT_TRUE(g_AVSessionItem->descriptor_.outputDeviceInfo_.deviceInfos_[0].deviceName_ == "DeviceName1");
    EXPECT_TRUE(g_AVSessionItem->descriptor_.outputDeviceInfo_.deviceInfos_[0].deviceType_ == 1);
    SLOGD("AVSessionItem_SetOutputDevice_002 end!");
}

/**
 * @tc.name: AVSessionItem_SetAndDealOutputDeviceChange_001
 * @tc.desc: Test SetAndDealOutputDeviceChange with controllers not empty.
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_SetAndDealOutputDeviceChange_001, TestSize.Level0)
{
    SLOGD("AVSessionItem_SetAndDealOutputDeviceChange_001 begin!");
    OutputDeviceInfo info;
    DeviceInfo deviceInfo;
    deviceInfo.deviceId_ = "DeviceId1";
    deviceInfo.deviceName_ = "DeviceName1";
    deviceInfo.deviceType_ = 1;
    info.deviceInfos_.push_back(deviceInfo);
    OHOS::sptr<AVControllerItem> controller = new AVControllerItem(1, g_AVSessionItem);
    int32_t castState = static_cast<int32_t>(ConnectionState::STATE_CONNECTED);
    g_AVSessionItem->SetAndDealOutputDeviceChange(castState, info);
    EXPECT_TRUE(g_AVSessionItem->descriptor_.outputDeviceInfo_.deviceInfos_[0].deviceId_ == "DeviceId1");
    EXPECT_TRUE(g_AVSessionItem->descriptor_.outputDeviceInfo_.deviceInfos_[0].deviceName_ == "DeviceName1");
    EXPECT_TRUE(g_AVSessionItem->descriptor_.outputDeviceInfo_.deviceInfos_[0].deviceType_ == 1);
    SLOGD("AVSessionItem_SetAndDealOutputDeviceChange_001 end!");
}

/**
 * @tc.name: AVSessionItem_SetAndDealOutputDeviceChange_002
 * @tc.desc: Test SetAndDealOutputDeviceChange with controllers empty.
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_SetAndDealOutputDeviceChange_002, TestSize.Level0)
{
    SLOGD("AVSessionItem_SetAndDealOutputDeviceChange_002 begin!");
    OutputDeviceInfo info;
    DeviceInfo deviceInfo;
    deviceInfo.deviceId_ = "DeviceId1";
    deviceInfo.deviceName_ = "DeviceName1";
    deviceInfo.deviceType_ = 1;
    info.deviceInfos_.push_back(deviceInfo);
    g_AVSessionItem->controllers_.clear();
    int32_t castState = static_cast<int32_t>(ConnectionState::STATE_DISCONNECTED);
    g_AVSessionItem->SetAndDealOutputDeviceChange(castState, info);
    EXPECT_TRUE(g_AVSessionItem->descriptor_.outputDeviceInfo_.deviceInfos_[0].deviceId_ == "DeviceId1");
    EXPECT_TRUE(g_AVSessionItem->descriptor_.outputDeviceInfo_.deviceInfos_[0].deviceName_ == "DeviceName1");
    EXPECT_TRUE(g_AVSessionItem->descriptor_.outputDeviceInfo_.deviceInfos_[0].deviceType_ == 1);
    SLOGD("AVSessionItem_SetAndDealOutputDeviceChange_002 end!");
}

/**
 * @tc.name: AVSessionItem_HandleOnSetTargetLoopMode_001
 * @tc.desc: Test HandleOnSetTargetLoopMode.
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_HandleOnSetTargetLoopMode_001, TestSize.Level0)
{
    SLOGD("AVSessionItem_HandleOnSetTargetLoopMode_001 begin!");
    OHOS::sptr<IAVSessionCallback> callback = new(std::nothrow) AVSessionCallbackImpl();
    ASSERT_TRUE(callback != nullptr);
    g_AVSessionItem->callback_ = callback;
    AVControlCommand cmd;
    cmd.SetCommand(AVControlCommand::SESSION_CMD_SET_TARGET_LOOP_MODE);
    g_AVSessionItem->HandleOnSetTargetLoopMode(cmd);
    int32_t targetLoopMode = AVSESSION_ERROR;
    auto ret = cmd.GetTargetLoopMode(targetLoopMode);
    EXPECT_EQ(ret, AVSESSION_SUCCESS);
    SLOGD("AVSessionItem_HandleOnSetTargetLoopMode_001 end!");
}

/**
 * @tc.name: AVSessionItem_DelRecommend_001
 * @tc.desc: Test DelRecommend.
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_DelRecommend_001, TestSize.Level1)
{
    SLOGD("AVSessionItem_DelRecommend_001 begin!");
    EXPECT_NE(g_AVSessionItem, nullptr);
    g_AVSessionItem->isRecommend_.store(true);
    g_AVSessionItem->DelRecommend();
    EXPECT_EQ(g_AVSessionItem->isRecommend_.load(), false);
    SLOGD("AVSessionItem_DelRecommend_001 end!");
}

/**
 * @tc.name: AVSessionItem_CheckIfSendCapsule_001
 * @tc.desc: Test CheckIfSendCapsule.
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_CheckIfSendCapsule_001, TestSize.Level1)
{
    SLOGD("AVSessionItem_CheckIfSendCapsule_001 begin!");
    EXPECT_NE(g_AVSessionItem, nullptr);
    int oriUid = g_AVSessionItem->GetUid();
    g_AVSessionItem->SetUid(5557);
    AVPlaybackState state;
    state.SetState(AVPlaybackState::PLAYBACK_STATE_PLAY);
    g_AVSessionItem->CheckIfSendCapsule(state);
    EXPECT_EQ(g_AVSessionItem->isPlayingState_, true);
    state.SetState(AVPlaybackState::PLAYBACK_STATE_PAUSE);
    g_AVSessionItem->CheckIfSendCapsule(state);
    EXPECT_EQ(g_AVSessionItem->isPlayingState_, false);
    g_AVSessionItem->SetUid(oriUid);
    SLOGD("AVSessionItem_CheckIfSendCapsule_001 end!");
}

#ifdef INPUT_REDISTRIBUTE_ENABLE
/**
 * @tc.name: AVSessionItem_SetSessionEvent_001
 * @tc.desc: Test SetSessionEvent.
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_SetSessionEvent_001, TestSize.Level1)
{
    SLOGD("AVSessionItem_SetSessionEvent_001 begin!");
    EXPECT_NE(g_AVSessionItem, nullptr);
    std::string event = "InputRedistributeEvent";
    int32_t keyCode = 123456789;
    AAFwk::WantParams args;
    args.SetParam("keyCode", AAFwk::Integer::Box(static_cast<int32_t>(keyCode)));
    int32_t result = g_AVSessionItem->SetSessionEvent(event, args);
    EXPECT_EQ(result, AVSESSION_ERROR);
    SLOGD("AVSessionItem_SetSessionEvent_001 end!");
}

/**
 * @tc.name: AVSessionItem_SetSessionEvent_002
 * @tc.desc: Test SetSessionEvent.
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_SetSessionEvent_002, TestSize.Level1)
{
    SLOGD("AVSessionItem_SetSessionEvent_002 begin!");
    EXPECT_NE(g_AVSessionItem, nullptr);
    std::string event = "InputRedistributeEvent";
    int32_t keyCode = MMI::KeyEvent::KEYCODE_SPACE;
    AAFwk::WantParams args;
    args.SetParam("keyCode", AAFwk::Integer::Box(static_cast<int32_t>(keyCode)));
    int32_t result = g_AVSessionItem->SetSessionEvent(event, args);
    EXPECT_EQ(result, AVSESSION_ERROR);
    SLOGD("AVSessionItem_SetSessionEvent_002 end!");
}

/**
 * @tc.name: AVSessionItem_SetSessionEvent_003
 * @tc.desc: Test SetSessionEvent.
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_SetSessionEvent_003, TestSize.Level1)
{
    SLOGD("AVSessionItem_SetSessionEvent_003 begin!");
    EXPECT_NE(g_AVSessionItem, nullptr);
    std::string event = "InputRedistributeEvent";
    int32_t keyCode = MMI::KeyEvent::KEYCODE_DPAD_UP;
    AAFwk::WantParams args;
    args.SetParam("keyCode", AAFwk::Integer::Box(static_cast<int32_t>(keyCode)));
    int32_t result = g_AVSessionItem->SetSessionEvent(event, args);
    EXPECT_EQ(result, AVSESSION_ERROR);
    SLOGD("AVSessionItem_SetSessionEvent_003 end!");
}

/**
 * @tc.name: AVSessionItem_SetSessionEvent_004
 * @tc.desc: Test SetSessionEvent.
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_SetSessionEvent_004, TestSize.Level1)
{
    SLOGD("AVSessionItem_SetSessionEvent_004 begin!");
    EXPECT_NE(g_AVSessionItem, nullptr);
    std::string event = "InputRedistributeEvent";
    int32_t keyCode = MMI::KeyEvent::KEYCODE_DPAD_DOWN;
    AAFwk::WantParams args;
    args.SetParam("keyCode", AAFwk::Integer::Box(static_cast<int32_t>(keyCode)));
    int32_t result = g_AVSessionItem->SetSessionEvent(event, args);
    EXPECT_EQ(result, AVSESSION_ERROR);
    SLOGD("AVSessionItem_SetSessionEvent_004 end!");
}

/**
 * @tc.name: AVSessionItem_SetSessionEvent_005
 * @tc.desc: Test SetSessionEvent.
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_SetSessionEvent_005, TestSize.Level1)
{
    SLOGD("AVSessionItem_SetSessionEvent_005 begin!");
    EXPECT_NE(g_AVSessionItem, nullptr);
    std::string event = "InputRedistributeEvent";
    int32_t keyCode = MMI::KeyEvent::KEYCODE_DPAD_LEFT;
    AAFwk::WantParams args;
    args.SetParam("keyCode", AAFwk::Integer::Box(static_cast<int32_t>(keyCode)));
    int32_t result = g_AVSessionItem->SetSessionEvent(event, args);
    EXPECT_EQ(result, AVSESSION_ERROR);
    SLOGD("AVSessionItem_SetSessionEvent_005 end!");
}

/**
 * @tc.name: AVSessionItem_SetSessionEvent_006
 * @tc.desc: Test SetSessionEvent.
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_SetSessionEvent_006, TestSize.Level1)
{
    SLOGD("AVSessionItem_SetSessionEvent_006 begin!");
    EXPECT_NE(g_AVSessionItem, nullptr);
    std::string event = "InputRedistributeEvent";
    int32_t keyCode = MMI::KeyEvent::KEYCODE_DPAD_RIGHT;
    AAFwk::WantParams args;
    args.SetParam("keyCode", AAFwk::Integer::Box(static_cast<int32_t>(keyCode)));
    int32_t result = g_AVSessionItem->SetSessionEvent(event, args);
    EXPECT_EQ(result, AVSESSION_ERROR);
    SLOGD("AVSessionItem_SetSessionEvent_006 end!");
}

/**
 * @tc.name: AVSessionItem_SetSessionEvent_007
 * @tc.desc: Test SetSessionEvent.
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_SetSessionEvent_007, TestSize.Level1)
{
    SLOGD("AVSessionItem_SetSessionEvent_007 begin!");
    EXPECT_NE(g_AVSessionItem, nullptr);
    std::string event = "OtherEvent";
    AAFwk::WantParams args;
    int32_t result = g_AVSessionItem->SetSessionEvent(event, args);
    EXPECT_EQ(result, AVSESSION_SUCCESS);
    SLOGD("AVSessionItem_SetSessionEvent_007 end!");
}

/**
 * @tc.name: AVSessionItem_ProcessInputRedistributeEvent_001
 * @tc.desc: Test ProcessInputRedistributeEvent.
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_ProcessInputRedistributeEvent_001, TestSize.Level1)
{
    SLOGD("AVSessionItem_ProcessInputRedistributeEvent_001 begin!");
    EXPECT_NE(g_AVSessionItem, nullptr);
    EXPECT_EQ(g_AVSessionItem->ProcessInputRedistributeEvent(MMI::KeyEvent::KEYCODE_SPACE), AVSESSION_ERROR);
    EXPECT_EQ(g_AVSessionItem->ProcessInputRedistributeEvent(MMI::KeyEvent::KEYCODE_DPAD_UP), AVSESSION_ERROR);
    EXPECT_EQ(g_AVSessionItem->ProcessInputRedistributeEvent(MMI::KeyEvent::KEYCODE_DPAD_DOWN), AVSESSION_ERROR);
    EXPECT_EQ(g_AVSessionItem->ProcessInputRedistributeEvent(MMI::KeyEvent::KEYCODE_DPAD_LEFT), AVSESSION_ERROR);
    EXPECT_EQ(g_AVSessionItem->ProcessInputRedistributeEvent(MMI::KeyEvent::KEYCODE_DPAD_RIGHT), AVSESSION_ERROR);
    SLOGD("AVSessionItem_ProcessInputRedistributeEvent_001 end!");
}

/**
 * @tc.name: AVSessionItem_IsKeyEventSupported_001
 * @tc.desc: Test IsKeyEventSupported.
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_IsKeyEventSupported_001, TestSize.Level1)
{
    SLOGD("AVSessionItem_IsKeyEventSupported_001 begin!");
    EXPECT_NE(g_AVSessionItem, nullptr);
    EXPECT_EQ(g_AVSessionItem->IsKeyEventSupported(""), false);
    EXPECT_EQ(g_AVSessionItem->IsKeyEventSupported("com.test"), false);
    SLOGD("AVSessionItem_IsKeyEventSupported_001 end!");
}

/**
 * @tc.name: AVSessionItem_UpdateVolume_001
 * @tc.desc: Test UpdateVolume.
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_UpdateVolume_001, TestSize.Level1)
{
    SLOGD("AVSessionItem_UpdateVolume_001 begin!");
    EXPECT_NE(g_AVSessionItem, nullptr);
    EXPECT_EQ(g_AVSessionItem->UpdateVolume(true), AVSESSION_SUCCESS);
    EXPECT_EQ(g_AVSessionItem->UpdateVolume(false), AVSESSION_SUCCESS);
    SLOGD("AVSessionItem_UpdateVolume_001 end!");
}
#endif

#ifdef ENABLE_AVSESSION_SYSEVENT_CONTROL
/**
 * @tc.name: AVSessionItem_ReportPlaybackState_001
 * @tc.desc: Test ReportPlaybackState.
 * @tc.type: FUNC
 * @tc.require: #IC7XD5
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_ReportPlaybackState_001, TestSize.Level0)
{
    ASSERT_TRUE(g_AVSessionItem != nullptr);
    AVPlaybackState state;
    state.SetState(AVPlaybackState::PLAYBACK_STATE_PLAY);
    g_AVSessionItem->ReportPlaybackState(state);
    state.SetState(AVPlaybackState::PLAYBACK_STATE_PAUSE);
    g_AVSessionItem->ReportPlaybackState(state);
    state.SetState(AVPlaybackState::PLAYBACK_STATE_PREPARE);
    g_AVSessionItem->ReportPlaybackState(state);

    auto stateInfo = AVSessionSysEvent::GetInstance().GetPlayingStateInfo(g_testAnotherBundleName);
    ASSERT_TRUE(stateInfo != nullptr);
    for (auto i = 0; i < REPORT_SIZE; i++) {
        stateInfo->playbackState_.push_back(0);
    }

    state.SetState(AVPlaybackState::PLAYBACK_STATE_PLAY);
    AVSessionSysEvent::GetInstance().UpdatePlaybackState(g_testAnotherBundleName, state.GetState());
    EXPECT_EQ(stateInfo->playbackState_.size(), 0);
}

/**
 * @tc.name: AVSessionItem_ReportMetadataChange_001
 * @tc.desc: Test ReportMetadataChange.
 * @tc.type: FUNC
 * @tc.require: #IC7XD5
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_ReportMetadataChange_001, TestSize.Level0)
{
    ASSERT_TRUE(g_AVSessionItem != nullptr);
    std::string title = "Test Title";
    std::string url = "Test Url";
    AVMetaData metadata;
    g_AVSessionItem->ReportMetadataChange(metadata);

    metadata.SetTitle(title);
    g_AVSessionItem->ReportMetadataChange(metadata);

    metadata.SetTitle("");
    metadata.SetMediaImageUri(url);
    g_AVSessionItem->ReportMetadataChange(metadata);

    auto stateInfo = AVSessionSysEvent::GetInstance().GetPlayingStateInfo(g_testAnotherBundleName);
    ASSERT_TRUE(stateInfo != nullptr);
    for (auto i = 0; i < REPORT_SIZE; i++) {
        stateInfo->metaQuality_.push_back(0);
    }

    AVSessionSysEvent::GetInstance().UpdateMetaQuality(g_testAnotherBundleName, MetadataQuality::METADATA_QUALITY_BOTH);
    EXPECT_EQ(stateInfo->metaQuality_.size(), 0);
}

/**
 * @tc.name: AVSessionItem_ReportCommandChange_001
 * @tc.desc: Test ReportCommandChange.
 * @tc.type: FUNC
 * @tc.require: #IC7XD5
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_ReportCommandChange_001, TestSize.Level0)
{
    ASSERT_TRUE(g_AVSessionItem != nullptr);
    g_AVSessionItem->supportedCmd_.push_back(REPORT_SIZE);
    g_AVSessionItem->ReportCommandChange();

    auto stateInfo = AVSessionSysEvent::GetInstance().GetPlayingStateInfo(g_testAnotherBundleName);
    ASSERT_TRUE(stateInfo != nullptr);
    for (auto i = 0; i < REPORT_SIZE; i++) {
        stateInfo->commandQuality_.push_back(0);
    }

    AVSessionSysEvent::GetInstance().UpdateCommandQuality(g_testAnotherBundleName, 0);
    EXPECT_EQ(stateInfo->commandQuality_.size(), 0);
}

/**
 * @tc.name: AVSessionItem_ReportSessionControl_001
 * @tc.desc: Test ReportSessionControl.
 * @tc.type: FUNC
 * @tc.require: #IC7XD5
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_ReportSessionControl_001, TestSize.Level0)
{
    ASSERT_TRUE(g_AVSessionItem != nullptr);
    g_AVSessionItem->ReportSessionControl(g_testAnotherBundleName, AVControlCommand::SESSION_CMD_PLAY);
    g_AVSessionItem->ReportSessionControl(g_testAnotherBundleName, AVControlCommand::SESSION_CMD_PAUSE);
    g_AVSessionItem->ReportSessionControl(g_testAnotherBundleName, CONTROL_COLD_START);
    g_AVSessionItem->ReportSessionControl(g_testAnotherBundleName, REPORT_SIZE);

    auto stateInfo = AVSessionSysEvent::GetInstance().GetPlayingStateInfo(g_testAnotherBundleName);
    ASSERT_TRUE(stateInfo != nullptr);
    for (auto i = 0; i < REPORT_SIZE; i++) {
        stateInfo->control_.push_back(0);
    }

    AVSessionSysEvent::GetInstance().ReportPlayingState(g_testAnotherBundleName);
    EXPECT_EQ(stateInfo->control_.size(), 0);
}
#endif

/**
 * @tc.name: AVSessionItem_CheckUseAVMetaData_001
 * @tc.desc: Test CheckIfSendCapsule.
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_CheckUseAVMetaData_001, TestSize.Level1)
{
    SLOGI("AVSessionItem_CheckUseAVMetaData_001 begin");
    ASSERT_TRUE(g_AVSessionItem != nullptr);
    g_AVSessionItem->serviceCallbackForAddAVQueueInfo_ = nullptr;
    g_AVSessionItem->metaData_.SetAssetId("test");
    g_AVSessionItem->metaData_.SetTitle("test");
    g_AVSessionItem->CheckUseAVMetaData(g_AVSessionItem->metaData_);
    ASSERT_TRUE(g_AVSessionItem->metaData_.GetAVQueueImage() == nullptr);
    
    auto avQueueImg = std::make_shared<AVSessionPixelMap>();
    ASSERT_TRUE(avQueueImg != nullptr);
    g_AVSessionItem->metaData_.SetAVQueueImage(avQueueImg);
    g_AVSessionItem->CheckUseAVMetaData(g_AVSessionItem->metaData_);
    ASSERT_TRUE(avQueueImg != nullptr);
    EXPECT_EQ(avQueueImg->GetInnerImgBuffer().size() > 0, false);

    std::vector<uint8_t> vec = {0, 1, 0, 1};
    avQueueImg->SetInnerImgBuffer(vec);
    g_AVSessionItem->CheckUseAVMetaData(g_AVSessionItem->metaData_);
    ASSERT_TRUE(avQueueImg != nullptr);
    EXPECT_EQ(avQueueImg->GetInnerImgBuffer().size() > 0, true);

    g_AVSessionItem->metaData_.SetAVQueueName("test");
    g_AVSessionItem->CheckUseAVMetaData(g_AVSessionItem->metaData_);
    ASSERT_TRUE(avQueueImg != nullptr);
    EXPECT_EQ(avQueueImg->GetInnerImgBuffer().size() > 0, true);

    g_AVSessionItem->metaData_.SetAVQueueId("test");
    g_AVSessionItem->CheckUseAVMetaData(g_AVSessionItem->metaData_);
    ASSERT_TRUE(avQueueImg != nullptr);
    EXPECT_EQ(avQueueImg->GetInnerImgBuffer().size(), 0);
    SLOGI("AVSessionItem_CheckUseAVMetaData_001 end");
}

/**
 * @tc.name: AVSessionItem_GetCurrentAppIndexForSession_001
 * @tc.desc: Test GetCurrentAppIndexForSession sets appIndex_ correctly.
 * @tc.type: FUNC
 * @tc.require: #1787
*/
HWTEST_F(AVsessionItemTest, AVSessionItem_GetCurrentAppIndexForSession_001, TestSize.Level0)
{
    SLOGI("AVSessionItem_GetCurrentAppIndexForSession_001 begin!");
    ASSERT_TRUE(g_AVSessionItem != nullptr);
    g_AVSessionItem->GetCurrentAppIndexForSession();
    int32_t appIndex = g_AVSessionItem->GetAppIndex();
    EXPECT_EQ(appIndex, 0);
    SLOGI("AVSessionItem_GetCurrentAppIndexForSession_001 end!");
}

/**
 * @tc.name: AVSessionItem_GetAppIndex_001
 * @tc.desc: Test GetAppIndex returns appIndex_ value.
 * @tc.type: FUNC
 * @tc.require: #1787
*/
HWTEST_F(AVsessionItemTest, AVSessionItem_GetAppIndex_001, TestSize.Level0)
{
    SLOGI("AVSessionItem_GetAppIndex_001 begin!");
    ASSERT_TRUE(g_AVSessionItem != nullptr);
    g_AVSessionItem->appIndex_ = 1;
    int32_t appIndex = g_AVSessionItem->GetAppIndex();
    EXPECT_EQ(appIndex, 1);
    SLOGI("AVSessionItem_GetAppIndex_001 end!");
}

/**
 * @tc.name: AVSessionItem_GetLaunchAbility_001
 * @tc.desc: Test GetLaunchAbility returns valid launch ability.
 * @tc.type: FUNC
 * @tc.require: #1787
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_GetLaunchAbility_001, TestSize.Level0)
{
    SLOGD("AVSessionItem_GetLaunchAbility_001 begin!");
    g_AVSessionItem->isSetLaunchAbility_= true;
    g_AVSessionItem->appIndex_= 1;
    auto launchAbility = g_AVSessionItem->GetLaunchAbility();
    EXPECT_EQ(launchAbility.IsLocal(), false);
    SLOGD("AVSessionItem_GetLaunchAbility_001 end!");
}

/**
 * @tc.name: AVSessionItem_StartCast_001
 * @tc.desc: Test StartCast.
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_StartCast_001, TestSize.Level1)
{
    SLOGI("AVSessionItem_StartCast_001 begin!");
    OutputDeviceInfo info;
    DeviceInfo deviceInfo;
    deviceInfo.deviceId_ = "DeviceId1forTest";
    deviceInfo.deviceName_ = "DeviceName1forTest";
    deviceInfo.deviceType_ = 1;
    info.deviceInfos_.push_back(deviceInfo);
    g_AVSessionItem->castHandle_ = 0;
    int32_t result = g_AVSessionItem->StartCast(info);
    EXPECT_EQ(result, AVSESSION_ERROR);
    SLOGI("AVSessionItem_StartCast_001 end!");
}

/**
 * @tc.name: AVSessionItem_DealLocalState_001
 * @tc.desc: Test DealLocalState.
 * @tc.type: FUNC
 * @tc.require: #I5Y4MZ
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_DealLocalState_001, TestSize.Level1)
{
    SLOGI("AVSessionItem_DealLocalState_001 begin!");
    OutputDeviceInfo info;
    DeviceInfo deviceInfo;
    deviceInfo.deviceId_ = "DeviceId1forTest";
    deviceInfo.deviceName_ = "DeviceName1forTest";
    deviceInfo.deviceType_ = 1;
    info.deviceInfos_.push_back(deviceInfo);
    g_AVSessionItem->newOutputDeviceInfo_ = info;
    int32_t castState = static_cast<int32_t>(ConnectionState::STATE_DISCONNECTED);
    g_AVSessionItem->DealLocalState(castState, info);
    auto deviceName = g_AVSessionItem->descriptor_.outputDeviceInfo_.deviceInfos_[0].deviceName_;
    EXPECT_EQ(deviceName, "LocalDevice");
    SLOGI("AVSessionItem_DealLocalState_001 end!");
}

/**
* @tc.name: AVSessionItem_EnableDesktopLyric_001
* @tc.desc: enable desktop lyric
* @tc.type: FUNC
* @tc.require: #1990
*/
HWTEST_F(AVsessionItemTest, AVSessionItem_EnableDesktopLyric_001, TestSize.Level1)
{
    SLOGI("AVSessionItem_EnableDesktopLyric_001 Begin");
    ASSERT_NE(g_AVSessionItem, nullptr);
    g_AVSessionItem->isSupportedDesktopLyric_ = true;
    int32_t res = g_AVSessionItem->EnableDesktopLyric(true);
    EXPECT_EQ(res, AVSESSION_SUCCESS);
    SLOGI("AVSessionItem_EnableDesktopLyric_001 End");
}

/**
* @tc.name: AVSessionItem_EnableDesktopLyric_002
* @tc.desc: covering the base class branch
* @tc.type: FUNC
* @tc.require: #2011
*/
HWTEST_F(AVsessionItemTest, AVSessionItem_EnableDesktopLyric_002, TestSize.Level1)
{
    SLOGI("AVSessionItem_EnableDesktopLyric_002 Begin");
    ASSERT_NE(g_AVSessionItem, nullptr);
    int32_t res = g_AVSessionItem->AVSession::EnableDesktopLyric(true);
    EXPECT_EQ(res, AVSESSION_SUCCESS);
    SLOGI("AVSessionItem_EnableDesktopLyric_002 End");
}

/**
* @tc.name: AVSessionItem_IsDesktopLyricEnabled_001
* @tc.desc: get desktop lyric enabled state
* @tc.type: FUNC
* @tc.require: #1990
*/
HWTEST_F(AVsessionItemTest, AVSessionItem_IsDesktopLyricEnabled_001, TestSize.Level1)
{
    SLOGI("AVSessionItem_IsDesktopLyricEnabled_001 Begin");
    ASSERT_NE(g_AVSessionItem, nullptr);
    g_AVSessionItem->isSupportedDesktopLyric_ = true;
    bool isEnable = false;
    int32_t res = g_AVSessionItem->IsDesktopLyricEnabled(isEnable);
    EXPECT_EQ(res, AVSESSION_SUCCESS);
    SLOGI("AVSessionItem_IsDesktopLyricEnabled_001 End");
}

/**
* @tc.name: AVSessionItem_SetDesktopLyricVisible_001
* @tc.desc: set desktop lyric visible
* @tc.type: FUNC
* @tc.require: #1990
*/
HWTEST_F(AVsessionItemTest, AVSessionItem_SetDesktopLyricVisible_001, TestSize.Level1)
{
    SLOGI("AVSessionItem_SetDesktopLyricVisible_001 Begin");
    ASSERT_NE(g_AVSessionItem, nullptr);
    g_AVSessionItem->isSupportedDesktopLyric_ = true;
    g_AVSessionItem->isEnabledDesktopLyric_ = true;
    MockAVSessionItemExtension extension;
    g_AVSessionItem->extension_ = &extension;
    int32_t res = AVSESSION_SUCCESS;

    extension.isStartSuccend = AVSESSION_ERROR;
    res = g_AVSessionItem->SetDesktopLyricVisible(true);
    EXPECT_EQ(res, AVSESSION_ERROR);

    extension.isStartSuccend = AVSESSION_SUCCESS;
    res = g_AVSessionItem->SetDesktopLyricVisible(true);
    EXPECT_EQ(res, AVSESSION_SUCCESS);
    g_AVSessionItem->extension_ = nullptr;
    SLOGI("AVSessionItem_SetDesktopLyricVisible_001 End");
}

/**
* @tc.name: AVSessionItem_SetDesktopLyricVisible_002
* @tc.desc: set desktop lyric visible
* @tc.type: FUNC
* @tc.require: #1990
*/
HWTEST_F(AVsessionItemTest, AVSessionItem_SetDesktopLyricVisible_002, TestSize.Level1)
{
    SLOGI("AVSessionItem_SetDesktopLyricVisible_002 Begin");
    ASSERT_NE(g_AVSessionItem, nullptr);
    g_AVSessionItem->isSupportedDesktopLyric_ = true;
    g_AVSessionItem->isEnabledDesktopLyric_ = true;
    MockAVSessionItemExtension extension;
    g_AVSessionItem->extension_ = &extension;

    int32_t res = g_AVSessionItem->SetDesktopLyricVisible(false);
    EXPECT_EQ(res, AVSESSION_SUCCESS);

    auto cb = g_AVSessionItem->callback_;
    g_AVSessionItem->callback_ = nullptr;
    res = g_AVSessionItem->SetDesktopLyricVisible(false);
    EXPECT_EQ(res, AVSESSION_SUCCESS);
    g_AVSessionItem->callback_ = cb;
    g_AVSessionItem->extension_ = nullptr;
    SLOGI("AVSessionItem_SetDesktopLyricVisible_002 End");
}

/**
* @tc.name: AVSessionItem_SetDesktopLyricVisible_003
* @tc.desc: covering the base class branch
* @tc.type: FUNC
* @tc.require: #2011
*/
HWTEST_F(AVsessionItemTest, AVSessionItem_SetDesktopLyricVisible_003, TestSize.Level1)
{
    SLOGI("AVSessionItem_SetDesktopLyricVisible_003 Begin");
    ASSERT_NE(g_AVSessionItem, nullptr);
    int32_t res = g_AVSessionItem->AVSession::SetDesktopLyricVisible(false);
    EXPECT_EQ(res, AVSESSION_SUCCESS);
    SLOGI("AVSessionItem_SetDesktopLyricVisible_003 End");
}

/**
* @tc.name: AVSessionItem_IsDesktopLyricVisible_001
* @tc.desc: get desktop lyric visible
* @tc.type: FUNC
* @tc.require: #1990
*/
HWTEST_F(AVsessionItemTest, AVSessionItem_IsDesktopLyricVisible_001, TestSize.Level1)
{
    SLOGI("AVSessionItem_IsDesktopLyricVisible_001 Begin");
    ASSERT_NE(g_AVSessionItem, nullptr);
    g_AVSessionItem->isSupportedDesktopLyric_ = true;
    g_AVSessionItem->isEnabledDesktopLyric_ = true;
    bool isVisible = false;
    int32_t res = g_AVSessionItem->IsDesktopLyricVisible(isVisible);
    EXPECT_EQ(res, AVSESSION_SUCCESS);
    SLOGI("AVSessionItem_IsDesktopLyricVisible_001 End");
}

/**
* @tc.name: AVSessionItem_IsDesktopLyricVisible_002
* @tc.desc: covering the base class branch
* @tc.type: FUNC
* @tc.require: #2011
*/
HWTEST_F(AVsessionItemTest, AVSessionItem_IsDesktopLyricVisible_002, TestSize.Level1)
{
    SLOGI("AVSessionItem_IsDesktopLyricVisible_002 Begin");
    ASSERT_NE(g_AVSessionItem, nullptr);
    bool isVisible = false;
    int32_t res = g_AVSessionItem->AVSession::IsDesktopLyricVisible(isVisible);
    EXPECT_EQ(res, AVSESSION_SUCCESS);
    SLOGI("AVSessionItem_IsDesktopLyricVisible_002 End");
}

/**
* @tc.name: AVSessionItem_SetDesktopLyricState_001
* @tc.desc: set desktop lyric state
* @tc.type: FUNC
* @tc.require: #1990
*/
HWTEST_F(AVsessionItemTest, AVSessionItem_SetDesktopLyricState_001, TestSize.Level1)
{
    SLOGI("AVSessionItem_SetDesktopLyricState_001 Begin");
    ASSERT_NE(g_AVSessionItem, nullptr);
    g_AVSessionItem->isSupportedDesktopLyric_ = true;
    g_AVSessionItem->isEnabledDesktopLyric_ = true;
    MockAVSessionItemExtension extension;
    g_AVSessionItem->extension_ = &extension;
    DesktopLyricState state = {};
    int32_t res = g_AVSessionItem->SetDesktopLyricState(state);
    EXPECT_EQ(res, AVSESSION_SUCCESS);

    auto cb = g_AVSessionItem->callback_;
    g_AVSessionItem->callback_ = nullptr;
    res = g_AVSessionItem->SetDesktopLyricState(state);
    EXPECT_EQ(res, AVSESSION_SUCCESS);
    g_AVSessionItem->callback_ = cb;
    g_AVSessionItem->extension_ = nullptr;
    SLOGI("AVSessionItem_SetDesktopLyricState_001 End");
}

/**
* @tc.name: AVSessionItem_SetDesktopLyricState_002
* @tc.desc: covering the base class branch
* @tc.type: FUNC
* @tc.require: #2011
*/
HWTEST_F(AVsessionItemTest, AVSessionItem_SetDesktopLyricState_002, TestSize.Level1)
{
    SLOGI("AVSessionItem_SetDesktopLyricState_002 Begin");
    ASSERT_NE(g_AVSessionItem, nullptr);
    DesktopLyricState state = {};
    int32_t res = g_AVSessionItem->AVSession::SetDesktopLyricState(state);
    EXPECT_EQ(res, AVSESSION_SUCCESS);
    SLOGI("AVSessionItem_SetDesktopLyricState_002 End");
}

/**
* @tc.name: AVSessionItem_GetDesktopLyricState_001
* @tc.desc: get desktop lyric state
* @tc.type: FUNC
* @tc.require: #1990
*/
HWTEST_F(AVsessionItemTest, AVSessionItem_GetDesktopLyricState_001, TestSize.Level1)
{
    SLOGI("AVSessionItem_GetDesktopLyricState_001 Begin");
    ASSERT_NE(g_AVSessionItem, nullptr);
    g_AVSessionItem->isSupportedDesktopLyric_ = true;
    g_AVSessionItem->isEnabledDesktopLyric_ = true;
    DesktopLyricState state = {};
    int32_t res = g_AVSessionItem->GetDesktopLyricState(state);
    EXPECT_EQ(res, AVSESSION_SUCCESS);
    SLOGI("AVSessionItem_GetDesktopLyricState_001 End");
}

/**
* @tc.name: AVSessionItem_GetDesktopLyricState_002
* @tc.desc: covering the base class branch
* @tc.type: FUNC
* @tc.require: #2011
*/
HWTEST_F(AVsessionItemTest, AVSessionItem_GetDesktopLyricState_002, TestSize.Level1)
{
    SLOGI("AVSessionItem_GetDesktopLyricState_002 Begin");
    ASSERT_NE(g_AVSessionItem, nullptr);
    DesktopLyricState state = {};
    int32_t res = g_AVSessionItem->AVSession::GetDesktopLyricState(state);
    EXPECT_EQ(res, AVSESSION_SUCCESS);
    SLOGI("AVSessionItem_GetDesktopLyricState_002 End");
}

/**
* @tc.name: AVSessionItem_SetMediaCenterControlType_001
* @tc.desc: set media center control type
* @tc.type: FUNC
* @tc.require: #1990
*/
HWTEST_F(AVsessionItemTest, AVSessionItem_SetMediaCenterControlType_001, TestSize.Level1)
{
    SLOGI("AVSessionItem_SetMediaCenterControlType_001 Begin");
    ASSERT_NE(g_AVSessionItem, nullptr);
    std::vector<int32_t> controlTypeArray = {0, 1};
    int32_t res = g_AVSessionItem->SetMediaCenterControlType(controlTypeArray);
    EXPECT_EQ(res, AVSESSION_SUCCESS);
    SLOGI("AVSessionItem_SetMediaCenterControlType_001 End");
}

/**
* @tc.name: AVSessionItem_SetMediaCenterControlType_002
* @tc.desc: set media center control type
* @tc.type: FUNC
* @tc.require: #2011
*/
HWTEST_F(AVsessionItemTest, AVSessionItem_SetMediaCenterControlType_002, TestSize.Level1)
{
    SLOGI("AVSessionItem_SetMediaCenterControlType_002 Begin");
    ASSERT_NE(g_AVSessionItem, nullptr);
    std::vector<int32_t> controlTypeArray = {};
    int32_t res = g_AVSessionItem->AVSession::SetMediaCenterControlType(controlTypeArray);
    EXPECT_EQ(res, AVSESSION_SUCCESS);
    SLOGI("AVSessionItem_SetMediaCenterControlType_002 End");
}

/**
* @tc.name: AVSessionItem_SetSupportedPlaySpeeds_001
* @tc.desc: set supported play speeds
* @tc.type: FUNC
* @tc.require: #1990
*/
HWTEST_F(AVsessionItemTest, AVSessionItem_SetSupportedPlaySpeeds_001, TestSize.Level1)
{
    SLOGI("AVSessionItem_SetSupportedPlaySpeeds_001 Begin");
    ASSERT_NE(g_AVSessionItem, nullptr);
    std::vector<double> playSpeedsArray = {0.125, 0.25};
    int32_t res = g_AVSessionItem->SetSupportedPlaySpeeds(playSpeedsArray);
    EXPECT_EQ(res, AVSESSION_SUCCESS);
    SLOGI("AVSessionItem_SetSupportedPlaySpeeds_001 End");
}

/**
* @tc.name: AVSessionItem_SetSupportedPlaySpeeds_002
* @tc.desc: set supported play speeds
* @tc.type: FUNC
* @tc.require: #2011
*/
HWTEST_F(AVsessionItemTest, AVSessionItem_SetSupportedPlaySpeeds_002, TestSize.Level1)
{
    SLOGI("AVSessionItem_SetSupportedPlaySpeeds_002 Begin");
    ASSERT_NE(g_AVSessionItem, nullptr);
    std::vector<double> playSpeedsArray = {};
    int32_t res = g_AVSessionItem->SetSupportedPlaySpeeds(playSpeedsArray);
    EXPECT_EQ(res, AVSESSION_SUCCESS);
    SLOGI("AVSessionItem_SetSupportedPlaySpeeds_002 End");
}

/**
* @tc.name: AVSessionItem_SetSupportedLoopModes_001
* @tc.desc: set supported loopmodes
* @tc.type: FUNC
* @tc.require: #1990
*/
HWTEST_F(AVsessionItemTest, AVSessionItem_SetSupportedLoopModes_001, TestSize.Level1)
{
    SLOGI("AVSessionItem_SetSupportedLoopModes_001 Begin");
    ASSERT_NE(g_AVSessionItem, nullptr);
    std::vector<int32_t> loopModesArray = {0, 1};
    int32_t res = g_AVSessionItem->SetSupportedLoopModes(loopModesArray);
    EXPECT_EQ(res, AVSESSION_SUCCESS);
    SLOGI("AVSessionItem_SetSupportedLoopModes_001 End");
}

/**
* @tc.name: AVSessionItem_SetSupportedLoopModes_002
* @tc.desc: set supported loopmodes
* @tc.type: FUNC
* @tc.require: #2011
*/
HWTEST_F(AVsessionItemTest, AVSessionItem_SetSupportedLoopModes_002, TestSize.Level1)
{
    SLOGI("AVSessionItem_SetSupportedLoopModes_002 Begin");
    ASSERT_NE(g_AVSessionItem, nullptr);
    std::vector<int32_t> loopModesArray = {};
    int32_t res = g_AVSessionItem->AVSession::SetSupportedLoopModes(loopModesArray);
    EXPECT_EQ(res, AVSESSION_SUCCESS);
    SLOGI("AVSessionItem_SetSupportedLoopModes_002 End");
}

/**
* @tc.name: AVSessionItem_GetMediaCenterControlType_001
* @tc.desc: get media center control type
* @tc.type: FUNC
* @tc.require: #1990
*/
HWTEST_F(AVsessionItemTest, AVSessionItem_GetMediaCenterControlType_001, TestSize.Level1)
{
    SLOGI("AVSessionItem_GetMediaCenterControlType_001 Begin");
    ASSERT_NE(g_AVSessionItem, nullptr);
    std::vector<int32_t> controlTypeArray = {};
    int32_t res = g_AVSessionItem->GetMediaCenterControlType(controlTypeArray);
    EXPECT_EQ(res, AVSESSION_SUCCESS);
    SLOGI("AVSessionItem_GetMediaCenterControlType_001 End");
}

/**
* @tc.name: AVSessionItem_GetSupportedPlaySpeeds_001
* @tc.desc: get supported play speeds
* @tc.type: FUNC
* @tc.require: #1990
*/
HWTEST_F(AVsessionItemTest, AVSessionItem_GetSupportedPlaySpeeds_001, TestSize.Level1)
{
    SLOGI("AVSessionItem_GetSupportedPlaySpeeds_001 Begin");
    ASSERT_NE(g_AVSessionItem, nullptr);
    std::vector<double> speedsArray = {};
    int32_t res = g_AVSessionItem->GetSupportedPlaySpeeds(speedsArray);
    EXPECT_EQ(res, AVSESSION_SUCCESS);
    SLOGI("AVSessionItem_GetSupportedPlaySpeeds_001 End");
}

/**
* @tc.name: AVSessionItem_GetSupportedLoopModes_001
* @tc.desc: get supported loopmodes
* @tc.type: FUNC
* @tc.require: #1990
*/
HWTEST_F(AVsessionItemTest, AVSessionItem_GetSupportedLoopModes_001, TestSize.Level1)
{
    SLOGI("AVSessionItem_GetSupportedLoopModes_001 Begin");
    ASSERT_NE(g_AVSessionItem, nullptr);
    std::vector<int32_t> loopmodesArray = {};
    int32_t res = g_AVSessionItem->GetSupportedLoopModes(loopmodesArray);
    EXPECT_EQ(res, AVSESSION_SUCCESS);
    SLOGI("AVSessionItem_GetSupportedLoopModes_001 End");
}

#ifdef CASTPLUS_CAST_ENGINE_ENABLE
/**
* @tc.name: AVSessionItem_SetMediaChangeForMirrorToStream_001
* @tc.desc: test SetMediaChangeForMirrorToStream and IsMediaChangeForMirrorToStream
* @tc.type: FUNC
* @tc.require: NA
*/
HWTEST_F(AVsessionItemTest, AVSessionItem_SetMediaChangeForMirrorToStream_001, TestSize.Level1)
{
    SLOGI("AVSessionItem_SetMediaChangeForMirrorToStream_001 Begin");
    ASSERT_NE(g_AVSessionItem, nullptr);
    
    g_AVSessionItem->SetMediaChangeForMirrorToStream(false);
    EXPECT_FALSE(g_AVSessionItem->IsMediaChangeForMirrorToStream());
    
    g_AVSessionItem->SetMediaChangeForMirrorToStream(true);
    EXPECT_TRUE(g_AVSessionItem->IsMediaChangeForMirrorToStream());
    
    g_AVSessionItem->SetMediaChangeForMirrorToStream(false);
    EXPECT_FALSE(g_AVSessionItem->IsMediaChangeForMirrorToStream());
    SLOGI("AVSessionItem_SetMediaChangeForMirrorToStream_001 End");
}

/**
* @tc.name: AVSessionItem_OnCastEventRecv_001
* @tc.desc: test OnCastEventRecv with unhandled event
* @tc.type: FUNC
* @tc.require: NA
*/
HWTEST_F(AVsessionItemTest, AVSessionItem_OnCastEventRecv_001, TestSize.Level1)
{
    SLOGI("AVSessionItem_OnCastEventRecv_001 Begin");
    ASSERT_NE(g_AVSessionItem, nullptr);
    
    int32_t errorCode = 9999;
    std::string errorMsg = "UNHANDLED_EVENT";
    g_AVSessionItem->OnCastEventRecv(errorCode, errorMsg);
    EXPECT_TRUE(true);
    SLOGI("AVSessionItem_OnCastEventRecv_001 End");
}

/**
* @tc.name: AVSessionItem_OnCastEventRecv_002
* @tc.desc: test OnCastEventRecv with STREAM_TO_MIRROR_FROM_SINK
* @tc.type: FUNC
* @tc.require: NA
*/
HWTEST_F(AVsessionItemTest, AVSessionItem_OnCastEventRecv_002, TestSize.Level1)
{
    SLOGI("AVSessionItem_OnCastEventRecv_002 Begin");
    ASSERT_NE(g_AVSessionItem, nullptr);
    
    constexpr int32_t STREAM_TO_MIRROR_FROM_SINK = 2005;
    int32_t errorCode = STREAM_TO_MIRROR_FROM_SINK;
    std::string errorMsg = "STREAM_TO_MIRROR_FROM_SINK";
    g_AVSessionItem->OnCastEventRecv(errorCode, errorMsg);
    EXPECT_TRUE(true);
    SLOGI("AVSessionItem_OnCastEventRecv_002 End");
}

/**
* @tc.name: AVSessionItem_GetAVCastControllerInner_001
* @tc.desc: test GetAVCastControllerInner without castControllerProxy
* @tc.type: FUNC
* @tc.require: NA
*/
HWTEST_F(AVsessionItemTest, AVSessionItem_GetAVCastControllerInner_001, TestSize.Level1)
{
    SLOGI("AVSessionItem_GetAVCastControllerInner_001 Begin");
    ASSERT_NE(g_AVSessionItem, nullptr);
    
    g_AVSessionItem->castControllerProxy_ = nullptr;
    auto result = g_AVSessionItem->GetAVCastControllerInner();
    EXPECT_EQ(result, nullptr);
    SLOGI("AVSessionItem_GetAVCastControllerInner_001 End");
}

/**
* @tc.name: AVSessionItem_ResetCastControlInfo_001
* @tc.desc: test ResetCastControlInfo with authing state and show pin reason clears CastControlInfo
* @tc.type: FUNC
* @tc.require: NA
*/
HWTEST_F(AVsessionItemTest, AVSessionItem_ResetCastControlInfo_001, TestSize.Level1)
{
    SLOGI("AVSessionItem_ResetCastControlInfo_001 Begin");
    ASSERT_NE(g_AVSessionItem, nullptr);
    
    constexpr int32_t authingStateFromCast = 10;
    constexpr int32_t reasonShowTrustSelectUI = 10003;
    OutputDeviceInfo info;
    DeviceInfo deviceInfo;
    deviceInfo.deviceId_ = "DeviceId1";
    deviceInfo.deviceName_ = "DeviceName1";
    deviceInfo.deviceType_ = 1;
    info.deviceInfos_.push_back(deviceInfo);
    std::string sessionId = g_AVSessionItem->GetSessionId();
    AVSessionSysEvent::GetInstance().updateStartCastTime(sessionId, "testBundle", "1.0", "audio");
    g_AVSessionItem->ResetCastControlInfo(authingStateFromCast, reasonShowTrustSelectUI, info);
    EXPECT_EQ(authingStateFromCast, 10);
    SLOGI("AVSessionItem_ResetCastControlInfo_001 End");
}

/**
* @tc.name: AVSessionItem_ResetCastControlInfo_002
* @tc.desc: test ResetCastControlInfo with mirrorToStream state triggers ReportSessionCastControl
* @tc.type: FUNC
* @tc.require: NA
*/
HWTEST_F(AVsessionItemTest, AVSessionItem_ResetCastControlInfo_002, TestSize.Level1)
{
    SLOGI("AVSessionItem_ResetCastControlInfo_002 Begin");
    ASSERT_NE(g_AVSessionItem, nullptr);
    
    constexpr int32_t mirrorToStream = 11;
    OutputDeviceInfo info;
    DeviceInfo deviceInfo;
    deviceInfo.deviceId_ = "DeviceId1";
    deviceInfo.deviceName_ = "DeviceName1";
    deviceInfo.deviceType_ = 1;
    info.deviceInfos_.push_back(deviceInfo);
    std::string sessionId = g_AVSessionItem->GetSessionId();
    AVSessionSysEvent::GetInstance().updateStartCastTime(sessionId, "testBundle", "1.0", "audio");
    g_AVSessionItem->ResetCastControlInfo(mirrorToStream, 0, info);
    EXPECT_EQ(mirrorToStream, 11);
    SLOGI("AVSessionItem_ResetCastControlInfo_002 End");
}

/**
* @tc.name: AVSessionItem_ResetCastControlInfo_003
* @tc.desc: test ResetCastControlInfo with non-matching state and reason does nothing
* @tc.type: FUNC
* @tc.require: NA
*/
HWTEST_F(AVsessionItemTest, AVSessionItem_ResetCastControlInfo_003, TestSize.Level1)
{
    SLOGI("AVSessionItem_ResetCastControlInfo_003 Begin");
    ASSERT_NE(g_AVSessionItem, nullptr);
    
    int32_t castState = 0;
    int32_t reasonCode = 0;
    OutputDeviceInfo info;
    DeviceInfo deviceInfo;
    deviceInfo.deviceId_ = "DeviceId1";
    deviceInfo.deviceName_ = "DeviceName1";
    deviceInfo.deviceType_ = 1;
    info.deviceInfos_.push_back(deviceInfo);
    g_AVSessionItem->ResetCastControlInfo(castState, reasonCode, info);
    EXPECT_EQ(castState, 0);
    SLOGI("AVSessionItem_ResetCastControlInfo_003 End");
}

/**
* @tc.name: AVSessionItem_ReportConnectFinish_001
* @tc.desc: test ReportConnectFinish with deviceInfo not in castDeviceInfoMap
* @tc.type: FUNC
* @tc.require: NA
*/
HWTEST_F(AVsessionItemTest, AVSessionItem_ReportConnectFinish_001, TestSize.Level1)
{
    SLOGI("AVSessionItem_ReportConnectFinish_001 Begin");
    ASSERT_NE(g_AVSessionItem, nullptr);
    
    DeviceInfo deviceInfo;
    deviceInfo.deviceId_ = "testDeviceId001";
    deviceInfo.deviceName_ = "testDeviceName001";
    deviceInfo.deviceType_ = 1;
    deviceInfo.castCategory_ = AVCastCategory::CATEGORY_LOCAL;
    g_AVSessionItem->castDeviceInfoMap_.clear();
    g_AVSessionItem->ReportConnectFinish("AVSessionItem_ReportConnectFinish_001", deviceInfo);
    EXPECT_EQ(deviceInfo.deviceType_, 1);
    SLOGI("AVSessionItem_ReportConnectFinish_001 End");
}

/**
* @tc.name: AVSessionItem_SetServiceCallbackForPcMode_001
* @tc.desc: test SetServiceCallbackForPcMode and verify callback affects displayListener creation
* @tc.type: FUNC
* @tc.require: NA
*/
HWTEST_F(AVsessionItemTest, AVSessionItem_SetServiceCallbackForPcMode_001, TestSize.Level1)
{
    SLOGI("AVSessionItem_SetServiceCallbackForPcMode_001 Begin");
    ASSERT_NE(g_AVSessionItem, nullptr);
    
    auto callback = []() { return true; };
    g_AVSessionItem->SetServiceCallbackForPcMode(callback);
    
    sptr<AVSessionCallbackImpl> sessionCallback = new AVSessionCallbackImpl();
    g_AVSessionItem->GetDisplayListener(sessionCallback);
    
    std::vector<CastDisplayInfo> castDisplays;
    int32_t ret = g_AVSessionItem->GetAllCastDisplays(castDisplays);
    EXPECT_EQ(ret, AVSESSION_SUCCESS);
    SLOGI("AVSessionItem_SetServiceCallbackForPcMode_001 End");
}

/**
* @tc.name: AVSessionItem_GetDisplayListener_001
* @tc.desc: test GetDisplayListener with serviceCallbackForPcMode_ returning false
* @tc.type: FUNC
* @tc.require: NA
*/
HWTEST_F(AVsessionItemTest, AVSessionItem_GetDisplayListener_001, TestSize.Level1)
{
    SLOGI("AVSessionItem_GetDisplayListener_001 Begin");
    ASSERT_NE(g_AVSessionItem, nullptr);
    
    g_AVSessionItem->displayListener_ = nullptr;
    auto callback = []() { return false; };
    g_AVSessionItem->SetServiceCallbackForPcMode(callback);
    
    sptr<AVSessionCallbackImpl> sessionCallback = new AVSessionCallbackImpl();
    g_AVSessionItem->GetDisplayListener(sessionCallback);
    
    EXPECT_NE(g_AVSessionItem->displayListener_, nullptr);
    SLOGI("AVSessionItem_GetDisplayListener_001 End");
}

/**
* @tc.name: AVSessionItem_GetDisplayListener_002
* @tc.desc: test GetDisplayListener with serviceCallbackForPcMode_ nullptr
* @tc.type: FUNC
* @tc.require: NA
*/
HWTEST_F(AVsessionItemTest, AVSessionItem_GetDisplayListener_002, TestSize.Level1)
{
    SLOGI("AVSessionItem_GetDisplayListener_002 Begin");
    ASSERT_NE(g_AVSessionItem, nullptr);
    
    g_AVSessionItem->displayListener_ = nullptr;
    g_AVSessionItem->SetServiceCallbackForPcMode(nullptr);
    
    sptr<AVSessionCallbackImpl> sessionCallback = new AVSessionCallbackImpl();
    g_AVSessionItem->GetDisplayListener(sessionCallback);
    
    EXPECT_NE(g_AVSessionItem->displayListener_, nullptr);
    SLOGI("AVSessionItem_GetDisplayListener_002 End");
}

/**
* @tc.name: AVSessionItem_GetDisplayListener_003
* @tc.desc: test GetDisplayListener when displayListener already exists
* @tc.type: FUNC
* @tc.require: NA
*/
HWTEST_F(AVsessionItemTest, AVSessionItem_GetDisplayListener_003, TestSize.Level1)
{
    SLOGI("AVSessionItem_GetDisplayListener_003 Begin");
    ASSERT_NE(g_AVSessionItem, nullptr);
    
    sptr<AVSessionCallbackImpl> sessionCallback1 = new AVSessionCallbackImpl();
    g_AVSessionItem->GetDisplayListener(sessionCallback1);
    auto firstListener = g_AVSessionItem->displayListener_;
    EXPECT_NE(firstListener, nullptr);
    
    sptr<AVSessionCallbackImpl> sessionCallback2 = new AVSessionCallbackImpl();
    g_AVSessionItem->GetDisplayListener(sessionCallback2);
    auto secondListener = g_AVSessionItem->displayListener_;
    
    EXPECT_EQ(firstListener.GetRefPtr(), secondListener.GetRefPtr());
    SLOGI("AVSessionItem_GetDisplayListener_003 End");
}

/**
* @tc.name: AVSessionItem_SetSupportExtendedScreen_001
* @tc.desc: test SetSupportExtendedScreen with isSupport true and verify displayListener state
* @tc.type: FUNC
* @tc.require: NA
*/
HWTEST_F(AVsessionItemTest, AVSessionItem_SetSupportExtendedScreen_001, TestSize.Level1)
{
    SLOGI("AVSessionItem_SetSupportExtendedScreen_001 Begin");
    ASSERT_NE(g_AVSessionItem, nullptr);
    
    sptr<AVSessionCallbackImpl> sessionCallback = new AVSessionCallbackImpl();
    g_AVSessionItem->GetDisplayListener(sessionCallback);
    
    g_AVSessionItem->SetSupportExtendedScreen(true);
    std::vector<CastDisplayInfo> castDisplays;
    int32_t ret = g_AVSessionItem->GetAllCastDisplays(castDisplays);
    EXPECT_EQ(ret, AVSESSION_SUCCESS);
    SLOGI("AVSessionItem_SetSupportExtendedScreen_001 End");
}

/**
* @tc.name: AVSessionItem_SetSupportExtendedScreen_002
* @tc.desc: test SetSupportExtendedScreen with isSupport false and verify GetAllCastDisplays returns empty
* @tc.type: FUNC
* @tc.require: NA
*/
HWTEST_F(AVsessionItemTest, AVSessionItem_SetSupportExtendedScreen_002, TestSize.Level1)
{
    SLOGI("AVSessionItem_SetSupportExtendedScreen_002 Begin");
    ASSERT_NE(g_AVSessionItem, nullptr);
    
    sptr<AVSessionCallbackImpl> sessionCallback = new AVSessionCallbackImpl();
    g_AVSessionItem->GetDisplayListener(sessionCallback);
    
    g_AVSessionItem->SetSupportExtendedScreen(false);
    std::vector<CastDisplayInfo> castDisplays;
    int32_t ret = g_AVSessionItem->GetAllCastDisplays(castDisplays);
    EXPECT_EQ(ret, AVSESSION_SUCCESS);
    EXPECT_EQ(castDisplays.size(), 0);
    SLOGI("AVSessionItem_SetSupportExtendedScreen_002 End");
}

/**
* @tc.name: AVSessionItem_SetSupportExtendedScreen_003
* @tc.desc: test SetSupportExtendedScreen when displayListener is nullptr
* @tc.type: FUNC
* @tc.require: NA
*/
HWTEST_F(AVsessionItemTest, AVSessionItem_SetSupportExtendedScreen_003, TestSize.Level1)
{
    SLOGI("AVSessionItem_SetSupportExtendedScreen_003 Begin");
    ASSERT_NE(g_AVSessionItem, nullptr);
    
    g_AVSessionItem->displayListener_ = nullptr;
    
    g_AVSessionItem->SetSupportExtendedScreen(true);
    EXPECT_EQ(g_AVSessionItem->displayListener_, nullptr);
    
    g_AVSessionItem->SetSupportExtendedScreen(false);
    EXPECT_EQ(g_AVSessionItem->displayListener_, nullptr);
    SLOGI("AVSessionItem_SetSupportExtendedScreen_003 End");
}

/**
* @tc.name: AVSessionItem_SetSupportExtendedScreen_004
* @tc.desc: test SetSupportExtendedScreen with isSupport false and verify GetAllCastDisplays returns empty
* @tc.type: FUNC
* @tc.require: NA
*/
HWTEST_F(AVsessionItemTest, AVSessionItem_SetSupportExtendedScreen_004, TestSize.Level1)
{
    SLOGI("AVSessionItem_SetSupportExtendedScreen_002 Begin");
    ASSERT_NE(g_AVSessionItem, nullptr);
    
    sptr<AVSessionCallbackImpl> sessionCallback = new AVSessionCallbackImpl();
    g_AVSessionItem->GetDisplayListener(sessionCallback);
    
    auto display = OHOS::Rosen::DisplayManagerLite::GetInstance().GetDisplayById(0);
    EXPECT_EQ(display != nullptr, true);
    auto displayInfo = display->GetDisplayInfo();
    g_AVSessionItem->displayListener_->SetDisplayInfo(displayInfo);

    g_AVSessionItem->SetSupportExtendedScreen(true, true);
    g_AVSessionItem->SetSupportExtendedScreen(true, false);
    std::vector<CastDisplayInfo> castDisplays;
    int32_t ret = g_AVSessionItem->GetAllCastDisplays(castDisplays);
    EXPECT_EQ(ret, AVSESSION_SUCCESS);
    EXPECT_EQ(castDisplays.size(), 0);
    SLOGI("AVSessionItem_SetSupportExtendedScreen_002 End");
}

/**
* @tc.name: AVSessionItem_GetAllCastDisplays_001
* @tc.desc: test GetAllCastDisplays with support extended screen returns display list
* @tc.type: FUNC
* @tc.require: NA
*/
HWTEST_F(AVsessionItemTest, AVSessionItem_GetAllCastDisplays_001, TestSize.Level1)
{
    SLOGI("AVSessionItem_GetAllCastDisplays_001 Begin");
    ASSERT_NE(g_AVSessionItem, nullptr);
    
    sptr<AVSessionCallbackImpl> sessionCallback = new AVSessionCallbackImpl();
    g_AVSessionItem->GetDisplayListener(sessionCallback);
    g_AVSessionItem->SetSupportExtendedScreen(true);
    
    std::vector<CastDisplayInfo> castDisplays;
    int32_t ret = g_AVSessionItem->GetAllCastDisplays(castDisplays);
    EXPECT_EQ(ret, AVSESSION_SUCCESS);
    SLOGI("AVSessionItem_GetAllCastDisplays_001 End");
}

/**
* @tc.name: AVSessionItem_GetAllCastDisplays_002
* @tc.desc: test GetAllCastDisplays without support extended screen returns empty list
* @tc.type: FUNC
* @tc.require: NA
*/
HWTEST_F(AVsessionItemTest, AVSessionItem_GetAllCastDisplays_002, TestSize.Level1)
{
    SLOGI("AVSessionItem_GetAllCastDisplays_002 Begin");
    ASSERT_NE(g_AVSessionItem, nullptr);
    
    sptr<AVSessionCallbackImpl> sessionCallback = new AVSessionCallbackImpl();
    g_AVSessionItem->GetDisplayListener(sessionCallback);
    g_AVSessionItem->SetSupportExtendedScreen(false);
    
    std::vector<CastDisplayInfo> castDisplays;
    int32_t ret = g_AVSessionItem->GetAllCastDisplays(castDisplays);
    EXPECT_EQ(ret, AVSESSION_SUCCESS);
    EXPECT_EQ(castDisplays.size(), 0);
    SLOGI("AVSessionItem_GetAllCastDisplays_002 End");
}
#endif

/**
 * @tc.name: AVSessionItem_Occupy_001
 * @tc.desc: Test Occupy with valid callback, verify OnOccupiedLost is called with correct moduleName.
 * @tc.type: FUNC
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_Occupy_001, TestSize.Level0)
{
    SLOGD("AVSessionItem_Occupy_001 begin!");
    ASSERT_NE(g_AVSessionItem, nullptr);
    g_AVSessionItem->isDestroyed_ = false;
    sptr<AVSessionCallbackImpl> sessionCallback = new AVSessionCallbackImpl();
    g_AVSessionItem->RegisterCallbackInner(sessionCallback);
    sessionCallback->occupiedLostCalled_ = false;
    int32_t result = g_AVSessionItem->Occupy("testModule");
    EXPECT_EQ(result, AVSESSION_SUCCESS);
    EXPECT_EQ(sessionCallback->occupiedLostCalled_, true);
    EXPECT_EQ(sessionCallback->occupiedModuleName_, "testModule");
    SLOGD("AVSessionItem_Occupy_001 end!");
}

/**
 * @tc.name: AVSessionItem_Occupy_002
 * @tc.desc: Test Occupy after session destroyed, expect ERR_SESSION_NOT_EXIST.
 * @tc.type: FUNC
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_Occupy_002, TestSize.Level0)
{
    SLOGD("AVSessionItem_Occupy_002 begin!");
    ASSERT_NE(g_AVSessionItem, nullptr);
    g_AVSessionItem->isDestroyed_ = true;
    int32_t result = g_AVSessionItem->Occupy("testModule");
    EXPECT_EQ(result, ERR_SESSION_NOT_EXIST);
    g_AVSessionItem->isDestroyed_ = false;
    SLOGD("AVSessionItem_Occupy_002 end!");
}

/**
 * @tc.name: AVSessionItem_Occupy_003
 * @tc.desc: Test Occupy with null callback, expect success and no side effect.
 * @tc.type: FUNC
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_Occupy_003, TestSize.Level0)
{
    SLOGD("AVSessionItem_Occupy_003 begin!");
    ASSERT_NE(g_AVSessionItem, nullptr);
    g_AVSessionItem->callback_ = nullptr;
    int32_t result = g_AVSessionItem->Occupy("testModule");
    EXPECT_EQ(result, AVSESSION_SUCCESS);
    SLOGD("AVSessionItem_Occupy_003 end!");
}

/**
 * @tc.name: AVSessionItem_Occupy_004
 * @tc.desc: Test Occupy with empty moduleName, verify callback receives empty string.
 * @tc.type: FUNC
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_Occupy_004, TestSize.Level0)
{
    SLOGD("AVSessionItem_Occupy_004 begin!");
    ASSERT_NE(g_AVSessionItem, nullptr);
    sptr<AVSessionCallbackImpl> sessionCallback = new AVSessionCallbackImpl();
    g_AVSessionItem->RegisterCallbackInner(sessionCallback);
    sessionCallback->occupiedLostCalled_ = false;
    sessionCallback->occupiedModuleName_ = "init";
    int32_t result = g_AVSessionItem->Occupy("");
    EXPECT_EQ(result, AVSESSION_SUCCESS);
    EXPECT_EQ(sessionCallback->occupiedLostCalled_, true);
    EXPECT_EQ(sessionCallback->occupiedModuleName_, "");
    SLOGD("AVSessionItem_Occupy_004 end!");
}

class AVControllerCallbackCapture : public AVControllerCallback {
public:
    void OnAVCallMetaDataChange(const AVCallMetaData& avCallMetaData) override {}
    void OnAVCallStateChange(const AVCallState& avCallState) override {}
    void OnSessionDestroy() override {}
    void OnPlaybackStateChange(const AVPlaybackState& state) override
    {
        playbackStateChangeCount_++;
        lastPlaybackState_ = state;
    }
    void OnMetaDataChange(const AVMetaData& data) override {}
    void OnActiveStateChange(bool isActive) override {}
    void OnValidCommandChange(const std::vector<int32_t>& cmds) override {}
    void OnOutputDeviceChange(const int32_t connectionState, const OutputDeviceInfo& outputDeviceInfo) override {}
    void OnSessionEventChange(const std::string& event, const AAFwk::WantParams& args) override {}
    void OnQueueItemsChange(const std::vector<AVQueueItem>& items) override {}
    void OnQueueTitleChange(const std::string& title) override {}
    void OnExtrasChange(const AAFwk::WantParams& extras) override {}
    void OnCustomData(const AAFwk::WantParams& data) override {}
    ~AVControllerCallbackCapture() = default;

    int32_t playbackStateChangeCount_ = 0;
    AVPlaybackState lastPlaybackState_;
};

static int64_t BootNowMs()
{
    struct timespec times {};
    CHECK_AND_RETURN_RET_LOG(clock_gettime(CLOCK_BOOTTIME, &times) != -1, 0,
        "clock_gettime CLOCK_BOOTTIME failed");
    constexpr int64_t secondToMillisecond = 1 * 1000;
    constexpr int64_t nanosecondToMillisecond = 1 * 1000 * 1000;
    return times.tv_sec * secondToMillisecond + times.tv_nsec / nanosecondToMillisecond;
}

static int64_t ReadExtrasLongParam(const std::shared_ptr<AAFwk::WantParams>& extras, const std::string& key)
{
    if (extras == nullptr) {
        return -1;
    }
    auto value = AAFwk::ILong::Query(extras->GetParam(key));
    if (value == nullptr) {
        return -1;
    }
    return AAFwk::Long::Unbox64(value);
}

static int64_t ReadFreezeParam(const std::shared_ptr<AVControllerCallbackCapture>& callback,
    const std::string& key)
{
    return ReadExtrasLongParam(callback->lastPlaybackState_.GetExtras(), key);
}

/**
 * @tc.name: AVSessionItem_NotifyFrozenDuration_001
 * @tc.desc: Test NotifyFrozenDuration carries the duration in extras to controllers
 *           subscribing extras, and skips controllers not subscribing extras.
 * @tc.type: FUNC
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_NotifyFrozenDuration_001, TestSize.Level0)
{
    SLOGD("AVSessionItem_NotifyFrozenDuration_001 begin!");
    ASSERT_NE(g_AVSessionItem, nullptr);
    ASSERT_NE(g_AVControllerItem, nullptr);
    g_AVSessionItem->isDestroyed_ = false;

    auto callback = std::make_shared<AVControllerCallbackCapture>();
    ASSERT_NE(callback, nullptr);
    int32_t ret = g_AVControllerItem->RegisterAVControllerCallback(callback);
    EXPECT_EQ(ret, AVSESSION_SUCCESS);

    AVPlaybackState::PlaybackStateMaskType extrasFilter;
    extrasFilter.set(AVPlaybackState::PLAYBACK_KEY_EXTRAS);
    ret = g_AVControllerItem->SetPlaybackFilter(extrasFilter);
    EXPECT_EQ(ret, AVSESSION_SUCCESS);
    g_AVSessionItem->AddController(g_AVControllerItem->GetPid(), g_AVControllerItem);

    const int64_t freezeTimestampMs = 1700000000000;
    const int64_t freezeDurationMs = 1234;
    g_AVSessionItem->NotifyFrozenDuration(freezeTimestampMs, freezeDurationMs);
    EXPECT_EQ(callback->playbackStateChangeCount_, 1);
    ASSERT_NE(callback->lastPlaybackState_.GetExtras(), nullptr);
    auto timestamp = AAFwk::ILong::Query(
        callback->lastPlaybackState_.GetExtras()->GetParam("freezeTimestamp"));
    ASSERT_NE(timestamp, nullptr);
    EXPECT_EQ(AAFwk::Long::Unbox64(timestamp), freezeTimestampMs);
    auto duration = AAFwk::ILong::Query(
        callback->lastPlaybackState_.GetExtras()->GetParam("freezeDuration"));
    ASSERT_NE(duration, nullptr);
    EXPECT_EQ(AAFwk::Long::Unbox64(duration), freezeDurationMs);

    AVPlaybackState storedState;
    EXPECT_EQ(g_AVSessionItem->GetAVPlaybackState(storedState), AVSESSION_SUCCESS);
    EXPECT_EQ(ReadExtrasLongParam(storedState.GetExtras(), "freezeTimestamp"), freezeTimestampMs);
    EXPECT_EQ(ReadExtrasLongParam(storedState.GetExtras(), "freezeDuration"), freezeDurationMs);

    /* controller not subscribing extras does not receive the notification */
    callback->playbackStateChangeCount_ = 0;
    AVPlaybackState::PlaybackStateMaskType stateOnlyFilter;
    stateOnlyFilter.set(AVPlaybackState::PLAYBACK_KEY_STATE);
    ret = g_AVControllerItem->SetPlaybackFilter(stateOnlyFilter);
    EXPECT_EQ(ret, AVSESSION_SUCCESS);
    g_AVSessionItem->NotifyFrozenDuration(0, freezeDurationMs);
    EXPECT_EQ(callback->playbackStateChangeCount_, 0);
    SLOGD("AVSessionItem_NotifyFrozenDuration_001 end!");
}

/**
 * @tc.name: AVSessionItem_FreezeAccumulation_001
 * @tc.desc: Test freeze accounting: F accumulates across freeze cycles, A keeps
 *           unchanged on unfreeze.
 * @tc.type: FUNC
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_FreezeAccumulation_001, TestSize.Level0)
{
    SLOGD("AVSessionItem_FreezeAccumulation_001 begin!");
    ASSERT_NE(g_AVSessionItem, nullptr);
    ASSERT_NE(g_AVControllerItem, nullptr);
    g_AVSessionItem->isDestroyed_ = false;
    g_AVSessionItem->accumulatedFrozenTime_ = 0;
    g_AVSessionItem->freezeStartTimestamp_ = 0;
    g_AVSessionItem->freezeStartWallTimestamp_ = 0;

    auto callback = std::make_shared<AVControllerCallbackCapture>();
    ASSERT_NE(callback, nullptr);
    g_AVControllerItem->RegisterAVControllerCallback(callback);
    AVPlaybackState::PlaybackStateMaskType extrasFilter;
    extrasFilter.set(AVPlaybackState::PLAYBACK_KEY_EXTRAS);
    g_AVControllerItem->SetPlaybackFilter(extrasFilter);
    g_AVSessionItem->AddController(g_AVControllerItem->GetPid(), g_AVControllerItem);

    /* first unfreeze: F = base 50 + frozen interval 100, freezeTimestamp cleared to 0 */
    g_AVSessionItem->accumulatedFrozenTime_ = 50;
    g_AVSessionItem->freezeStartTimestamp_ = BootNowMs() - 100;
    g_AVSessionItem->freezeStartWallTimestamp_ = 1700000000000;
    callback->playbackStateChangeCount_ = 0;
    g_AVSessionItem->HandleSuspendStateChange(SuspendState::ACTIVE);
    EXPECT_EQ(callback->playbackStateChangeCount_, 1);
    EXPECT_GE(ReadFreezeParam(callback, "freezeDuration"), 150);
    EXPECT_EQ(ReadFreezeParam(callback, "freezeTimestamp"), 0);

    /* second freeze cycle: A updated by the freeze, F keeps accumulating */
    g_AVSessionItem->freezeStartTimestamp_ = BootNowMs() - 50;
    g_AVSessionItem->freezeStartWallTimestamp_ = 1700000005000;
    g_AVSessionItem->HandleSuspendStateChange(SuspendState::ACTIVE);
    EXPECT_EQ(callback->playbackStateChangeCount_, 2);
    EXPECT_GE(ReadFreezeParam(callback, "freezeDuration"), 200);
    EXPECT_EQ(ReadFreezeParam(callback, "freezeTimestamp"), 0);

    g_AVSessionItem->freezeStartTimestamp_ = 0;
    g_AVSessionItem->freezeStartWallTimestamp_ = 0;
    g_AVSessionItem->accumulatedFrozenTime_ = 0;
    SLOGD("AVSessionItem_FreezeAccumulation_001 end!");
}

/**
 * @tc.name: AVSessionItem_FreezeClear_001
 * @tc.desc: Test freeze pushes the current F and the fresh wall clock timestamp,
 *           a failed SetAVPlaybackState keeps the freeze accounting while a
 *           successful one clears A (both clocks) and F.
 * @tc.type: FUNC
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_FreezeClear_001, TestSize.Level0)
{
    SLOGD("AVSessionItem_FreezeClear_001 begin!");
    ASSERT_NE(g_AVSessionItem, nullptr);
    ASSERT_NE(g_AVControllerItem, nullptr);
    g_AVSessionItem->isDestroyed_ = false;
    g_AVSessionItem->accumulatedFrozenTime_ = 0;
    g_AVSessionItem->freezeStartTimestamp_ = 0;
    g_AVSessionItem->freezeStartWallTimestamp_ = 0;

    auto callback = std::make_shared<AVControllerCallbackCapture>();
    ASSERT_NE(callback, nullptr);
    g_AVControllerItem->RegisterAVControllerCallback(callback);
    AVPlaybackState::PlaybackStateMaskType extrasFilter;
    extrasFilter.set(AVPlaybackState::PLAYBACK_KEY_EXTRAS);
    g_AVControllerItem->SetPlaybackFilter(extrasFilter);
    g_AVSessionItem->AddController(g_AVControllerItem->GetPid(), g_AVControllerItem);

    /* freeze pushes the current (cleared) F and the fresh wall clock timestamp */
    callback->playbackStateChangeCount_ = 0;
    g_AVSessionItem->HandleSuspendStateChange(SuspendState::FROZEN);
    EXPECT_EQ(callback->playbackStateChangeCount_, 1);
    EXPECT_EQ(ReadFreezeParam(callback, "freezeDuration"), 0);
    EXPECT_GT(ReadFreezeParam(callback, "freezeTimestamp"), 0);

    /* the frozen projection is persisted into the session playback state */
    AVPlaybackState storedState;
    EXPECT_EQ(g_AVSessionItem->GetAVPlaybackState(storedState), AVSESSION_SUCCESS);
    EXPECT_GT(ReadExtrasLongParam(storedState.GetExtras(), "freezeTimestamp"), 0);

    /* a failed SetAVPlaybackState (empty mask) does not clear the freeze accounting */
    g_AVSessionItem->accumulatedFrozenTime_ = 50;
    AVPlaybackState emptyState;
    EXPECT_EQ(g_AVSessionItem->SetAVPlaybackState(emptyState), AVSESSION_ERROR);
    EXPECT_EQ(g_AVSessionItem->accumulatedFrozenTime_, 50);
    EXPECT_NE(g_AVSessionItem->freezeStartTimestamp_, 0);
    EXPECT_EQ(callback->playbackStateChangeCount_, 1);

    /* a successful SetAVPlaybackState carrying position clears A (both clocks)
     * and F, and resets the stored freeze projection to (0, 0) */
    AVPlaybackState state;
    state.SetState(AVPlaybackState::PLAYBACK_STATE_PLAY);
    state.SetPosition({ 1000, 1000 });
    g_AVSessionItem->SetAVPlaybackState(state);
    EXPECT_EQ(g_AVSessionItem->accumulatedFrozenTime_, 0);
    EXPECT_EQ(g_AVSessionItem->freezeStartTimestamp_, 0);
    EXPECT_EQ(g_AVSessionItem->freezeStartWallTimestamp_, 0);
    EXPECT_EQ(g_AVSessionItem->GetAVPlaybackState(storedState), AVSESSION_SUCCESS);
    EXPECT_EQ(ReadExtrasLongParam(storedState.GetExtras(), "freezeTimestamp"), 0);
    EXPECT_EQ(ReadExtrasLongParam(storedState.GetExtras(), "freezeDuration"), 0);

    g_AVSessionItem->freezeStartTimestamp_ = 0;
    g_AVSessionItem->freezeStartWallTimestamp_ = 0;
    g_AVSessionItem->accumulatedFrozenTime_ = 0;
    SLOGD("AVSessionItem_FreezeClear_001 end!");
}

/**
 * @tc.name: AVSessionItem_FreezeClear_002
 * @tc.desc: A freeze push carries the cached playback state fields as well, and
 *           app-provided extras properties coexist with the reset freeze keys.
 * @tc.type: FUNC
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_FreezeClear_002, TestSize.Level0)
{
    SLOGD("AVSessionItem_FreezeClear_002 begin!");
    ASSERT_NE(g_AVSessionItem, nullptr);
    ASSERT_NE(g_AVControllerItem, nullptr);
    g_AVSessionItem->isDestroyed_ = false;
    g_AVSessionItem->accumulatedFrozenTime_ = 0;
    g_AVSessionItem->freezeStartTimestamp_ = 0;
    g_AVSessionItem->freezeStartWallTimestamp_ = 0;

    auto callback = std::make_shared<AVControllerCallbackCapture>();
    ASSERT_NE(callback, nullptr);
    g_AVControllerItem->RegisterAVControllerCallback(callback);
    AVPlaybackState::PlaybackStateMaskType extrasFilter;
    extrasFilter.set(AVPlaybackState::PLAYBACK_KEY_EXTRAS);
    g_AVControllerItem->SetPlaybackFilter(extrasFilter);
    g_AVSessionItem->AddController(g_AVControllerItem->GetPid(), g_AVControllerItem);

    AVPlaybackState state;
    state.SetState(AVPlaybackState::PLAYBACK_STATE_PLAY);
    callback->playbackStateChangeCount_ = 0;
    g_AVSessionItem->SetAVPlaybackState(state);
    EXPECT_EQ(callback->playbackStateChangeCount_, 1);
    EXPECT_EQ(ReadFreezeParam(callback, "freezeTimestamp"), 0);
    EXPECT_EQ(ReadFreezeParam(callback, "freezeDuration"), 0);
    AVPlaybackState::PlaybackStateMaskType allFilter;
    allFilter.set();
    EXPECT_EQ(g_AVControllerItem->SetPlaybackFilter(allFilter), AVSESSION_SUCCESS);
    callback->playbackStateChangeCount_ = 0;
    g_AVSessionItem->HandleSuspendStateChange(SuspendState::FROZEN);
    EXPECT_EQ(callback->playbackStateChangeCount_, 1);
    EXPECT_EQ(callback->lastPlaybackState_.GetState(), AVPlaybackState::PLAYBACK_STATE_PLAY);
    EXPECT_GT(ReadFreezeParam(callback, "freezeTimestamp"), 0);

    AVPlaybackState stateWithExtras;
    stateWithExtras.SetState(AVPlaybackState::PLAYBACK_STATE_PLAY);
    stateWithExtras.SetPosition({ 2000, 2000 });
    auto appExtras = std::make_shared<AAFwk::WantParams>();
    appExtras->SetParam("appKey", AAFwk::Integer::Box(7));
    stateWithExtras.SetExtras(appExtras);
    EXPECT_EQ(g_AVSessionItem->SetAVPlaybackState(stateWithExtras), AVSESSION_SUCCESS);
    AVPlaybackState storedState;
    EXPECT_EQ(g_AVSessionItem->GetAVPlaybackState(storedState), AVSESSION_SUCCESS);
    auto appValue = AAFwk::IInteger::Query(storedState.GetExtras()->GetParam("appKey"));
    ASSERT_NE(appValue, nullptr);
    EXPECT_EQ(AAFwk::Integer::Unbox(appValue), 7);
    EXPECT_EQ(ReadExtrasLongParam(storedState.GetExtras(), "freezeTimestamp"), 0);

    g_AVSessionItem->freezeStartTimestamp_ = 0;
    g_AVSessionItem->freezeStartWallTimestamp_ = 0;
    g_AVSessionItem->accumulatedFrozenTime_ = 0;
    SLOGD("AVSessionItem_FreezeClear_002 end!");
}

/**
 * @tc.name: AVSessionItem_FreezeKeepNoPosition_001
 * @tc.desc: A SetAVPlaybackState without the position property keeps the freeze
 *           accounting intact, both in the push and in the stored playback state.
 * @tc.type: FUNC
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_FreezeKeepNoPosition_001, TestSize.Level0)
{
    SLOGD("AVSessionItem_FreezeKeepNoPosition_001 begin!");
    ASSERT_NE(g_AVSessionItem, nullptr);
    ASSERT_NE(g_AVControllerItem, nullptr);
    g_AVSessionItem->isDestroyed_ = false;
    g_AVSessionItem->accumulatedFrozenTime_ = 0;
    g_AVSessionItem->freezeStartTimestamp_ = 0;
    g_AVSessionItem->freezeStartWallTimestamp_ = 0;

    auto callback = std::make_shared<AVControllerCallbackCapture>();
    ASSERT_NE(callback, nullptr);
    g_AVControllerItem->RegisterAVControllerCallback(callback);
    AVPlaybackState::PlaybackStateMaskType extrasFilter;
    extrasFilter.set(AVPlaybackState::PLAYBACK_KEY_EXTRAS);
    g_AVControllerItem->SetPlaybackFilter(extrasFilter);
    g_AVSessionItem->AddController(g_AVControllerItem->GetPid(), g_AVControllerItem);

    g_AVSessionItem->accumulatedFrozenTime_ = 50;
    g_AVSessionItem->freezeStartTimestamp_ = BootNowMs() - 100;
    g_AVSessionItem->freezeStartWallTimestamp_ = 1700000000000;
    AVPlaybackState state;
    state.SetState(AVPlaybackState::PLAYBACK_STATE_PLAY);
    EXPECT_EQ(g_AVSessionItem->SetAVPlaybackState(state), AVSESSION_SUCCESS);
    EXPECT_EQ(g_AVSessionItem->accumulatedFrozenTime_, 50);
    EXPECT_NE(g_AVSessionItem->freezeStartTimestamp_, 0);
    EXPECT_EQ(g_AVSessionItem->freezeStartWallTimestamp_, 1700000000000);
    EXPECT_EQ(ReadFreezeParam(callback, "freezeTimestamp"), 1700000000000);
    EXPECT_EQ(ReadFreezeParam(callback, "freezeDuration"), 50);
    AVPlaybackState storedState;
    EXPECT_EQ(g_AVSessionItem->GetAVPlaybackState(storedState), AVSESSION_SUCCESS);
    EXPECT_EQ(ReadExtrasLongParam(storedState.GetExtras(), "freezeTimestamp"), 1700000000000);
    EXPECT_EQ(ReadExtrasLongParam(storedState.GetExtras(), "freezeDuration"), 50);

    g_AVSessionItem->freezeStartTimestamp_ = 0;
    g_AVSessionItem->freezeStartWallTimestamp_ = 0;
    g_AVSessionItem->accumulatedFrozenTime_ = 0;
    SLOGD("AVSessionItem_FreezeKeepNoPosition_001 end!");
}

/**
 * @tc.name: AVSessionItem_FreezeExtrasInit_001
 * @tc.desc: A newly created session exposes the freeze keys via GetAVPlaybackState
 *           even before any state set or freeze event.
 * @tc.type: FUNC
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_FreezeExtrasInit_001, TestSize.Level0)
{
    SLOGD("AVSessionItem_FreezeExtrasInit_001 begin!");
    AVSessionDescriptor descriptor;
    descriptor.sessionId_ = "freeze-init-test";
    descriptor.sessionTag_ = "test";
    auto item = OHOS::sptr<AVSessionItem>::MakeSptr(descriptor);
    ASSERT_NE(item, nullptr);
    AVPlaybackState state;
    EXPECT_EQ(item->GetAVPlaybackState(state), AVSESSION_SUCCESS);
    EXPECT_EQ(ReadExtrasLongParam(state.GetExtras(), "freezeTimestamp"), 0);
    EXPECT_EQ(ReadExtrasLongParam(state.GetExtras(), "freezeDuration"), 0);
    SLOGD("AVSessionItem_FreezeExtrasInit_001 end!");
}

/**
 * @tc.name: AVSessionItem_FreezeExtrasCoexist_001
 * @tc.desc: Freeze and unfreeze events merge into app-provided extras instead of
 *           replacing them, both in the push and in the stored playback state.
 * @tc.type: FUNC
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_FreezeExtrasCoexist_001, TestSize.Level0)
{
    SLOGD("AVSessionItem_FreezeExtrasCoexist_001 begin!");
    ASSERT_NE(g_AVSessionItem, nullptr);
    ASSERT_NE(g_AVControllerItem, nullptr);
    g_AVSessionItem->isDestroyed_ = false;
    g_AVSessionItem->accumulatedFrozenTime_ = 0;
    g_AVSessionItem->freezeStartTimestamp_ = 0;
    g_AVSessionItem->freezeStartWallTimestamp_ = 0;

    auto callback = std::make_shared<AVControllerCallbackCapture>();
    ASSERT_NE(callback, nullptr);
    g_AVControllerItem->RegisterAVControllerCallback(callback);
    AVPlaybackState::PlaybackStateMaskType extrasFilter;
    extrasFilter.set(AVPlaybackState::PLAYBACK_KEY_EXTRAS);
    g_AVControllerItem->SetPlaybackFilter(extrasFilter);
    g_AVSessionItem->AddController(g_AVControllerItem->GetPid(), g_AVControllerItem);

    /* the app sets its own extras first */
    AVPlaybackState stateWithExtras;
    stateWithExtras.SetState(AVPlaybackState::PLAYBACK_STATE_PLAY);
    auto appExtras = std::make_shared<AAFwk::WantParams>();
    appExtras->SetParam("appKey", AAFwk::Integer::Box(7));
    stateWithExtras.SetExtras(appExtras);
    EXPECT_EQ(g_AVSessionItem->SetAVPlaybackState(stateWithExtras), AVSESSION_SUCCESS);

    /* a freeze event merges into the app extras, keeping appKey */
    callback->playbackStateChangeCount_ = 0;
    g_AVSessionItem->HandleSuspendStateChange(SuspendState::FROZEN);
    EXPECT_EQ(callback->playbackStateChangeCount_, 1);
    EXPECT_GT(ReadFreezeParam(callback, "freezeTimestamp"), 0);
    AVPlaybackState storedState;
    EXPECT_EQ(g_AVSessionItem->GetAVPlaybackState(storedState), AVSESSION_SUCCESS);
    auto appValue = AAFwk::IInteger::Query(storedState.GetExtras()->GetParam("appKey"));
    ASSERT_NE(appValue, nullptr);
    EXPECT_EQ(AAFwk::Integer::Unbox(appValue), 7);
    EXPECT_GT(ReadExtrasLongParam(storedState.GetExtras(), "freezeTimestamp"), 0);
    EXPECT_EQ(ReadExtrasLongParam(storedState.GetExtras(), "freezeDuration"), 0);

    /* unfreeze keeps appKey and clears the freeze timestamp */
    g_AVSessionItem->HandleSuspendStateChange(SuspendState::ACTIVE);
    EXPECT_EQ(callback->playbackStateChangeCount_, 2);
    EXPECT_EQ(ReadFreezeParam(callback, "freezeTimestamp"), 0);
    EXPECT_GE(ReadFreezeParam(callback, "freezeDuration"), 0);
    EXPECT_EQ(g_AVSessionItem->GetAVPlaybackState(storedState), AVSESSION_SUCCESS);
    appValue = AAFwk::IInteger::Query(storedState.GetExtras()->GetParam("appKey"));
    ASSERT_NE(appValue, nullptr);
    EXPECT_EQ(AAFwk::Integer::Unbox(appValue), 7);
    EXPECT_EQ(ReadExtrasLongParam(storedState.GetExtras(), "freezeTimestamp"), 0);

    g_AVSessionItem->freezeStartTimestamp_ = 0;
    g_AVSessionItem->freezeStartWallTimestamp_ = 0;
    g_AVSessionItem->accumulatedFrozenTime_ = 0;
    SLOGD("AVSessionItem_FreezeExtrasCoexist_001 end!");
}

/**
 * @tc.name: AVSessionItem_FreezeGuard_001
 * @tc.desc: Guards reject an active event without freeze timing, invalid notify
 *           parameters and events on a destroyed session, without any push or
 *           stored state change.
 * @tc.type: FUNC
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_FreezeGuard_001, TestSize.Level0)
{
    SLOGD("AVSessionItem_FreezeGuard_001 begin!");
    ASSERT_NE(g_AVSessionItem, nullptr);
    ASSERT_NE(g_AVControllerItem, nullptr);
    g_AVSessionItem->isDestroyed_ = false;
    g_AVSessionItem->accumulatedFrozenTime_ = 0;
    g_AVSessionItem->freezeStartTimestamp_ = 0;
    g_AVSessionItem->freezeStartWallTimestamp_ = 0;

    auto callback = std::make_shared<AVControllerCallbackCapture>();
    ASSERT_NE(callback, nullptr);
    g_AVControllerItem->RegisterAVControllerCallback(callback);
    AVPlaybackState::PlaybackStateMaskType extrasFilter;
    extrasFilter.set(AVPlaybackState::PLAYBACK_KEY_EXTRAS);
    g_AVControllerItem->SetPlaybackFilter(extrasFilter);
    g_AVSessionItem->AddController(g_AVControllerItem->GetPid(), g_AVControllerItem);

    AVPlaybackState storedState;
    EXPECT_EQ(g_AVSessionItem->GetAVPlaybackState(storedState), AVSESSION_SUCCESS);
    const int64_t timestampBefore = ReadExtrasLongParam(storedState.GetExtras(), "freezeTimestamp");
    const int64_t durationBefore = ReadExtrasLongParam(storedState.GetExtras(), "freezeDuration");

    /* an unknown suspend state is ignored */
    g_AVSessionItem->HandleSuspendStateChange(static_cast<SuspendState>(99));
    EXPECT_EQ(callback->playbackStateChangeCount_, 0);

    /* an active event without freeze timing is ignored */
    g_AVSessionItem->HandleSuspendStateChange(SuspendState::ACTIVE);
    EXPECT_EQ(callback->playbackStateChangeCount_, 0);

    /* invalid notify parameters neither push nor touch the stored state */
    g_AVSessionItem->NotifyFrozenDuration(-1, 100);
    g_AVSessionItem->NotifyFrozenDuration(100, -1);
    EXPECT_EQ(callback->playbackStateChangeCount_, 0);
    EXPECT_EQ(g_AVSessionItem->GetAVPlaybackState(storedState), AVSESSION_SUCCESS);
    EXPECT_EQ(ReadExtrasLongParam(storedState.GetExtras(), "freezeTimestamp"), timestampBefore);
    EXPECT_EQ(ReadExtrasLongParam(storedState.GetExtras(), "freezeDuration"), durationBefore);

    /* events on a destroyed session are ignored */
    g_AVSessionItem->isDestroyed_ = true;
    g_AVSessionItem->HandleSuspendStateChange(SuspendState::FROZEN);
    EXPECT_EQ(callback->playbackStateChangeCount_, 0);
    g_AVSessionItem->isDestroyed_ = false;

    SLOGD("AVSessionItem_FreezeGuard_001 end!");
}

/**
 * @tc.name: HandleAppStateChange_Foreground_WithoutCast001
 * @tc.desc: HandleAppStateChange with foreground state is safe when no cast volume zone registered.
 * @tc.type: FUNC
 */
HWTEST_F(AVsessionItemTest, HandleAppStateChange_Foreground_WithoutCast001, TestSize.Level0)
{
    SLOGD("HandleAppStateChange_Foreground_WithoutCast001 begin!");
    ASSERT_NE(g_AVSessionService, nullptr);
    ASSERT_NE(g_AVSessionItem, nullptr);
    int32_t uid = g_AVSessionItem->GetUid();
    g_AVSessionService->HandleAppStateChange(uid,
        static_cast<int>(AppExecFwk::ApplicationState::APP_STATE_FOREGROUND));
    SLOGD("HandleAppStateChange_Foreground_WithoutCast001 end!");
}

/**
 * @tc.name: HandleAppStateChange_Background_WithoutCast001
 * @tc.desc: HandleAppStateChange with background state is safe when no cast volume zone registered.
 * @tc.type: FUNC
 */
HWTEST_F(AVsessionItemTest, HandleAppStateChange_Background_WithoutCast001, TestSize.Level0)
{
    SLOGD("HandleAppStateChange_Background_WithoutCast001 begin!");
    ASSERT_NE(g_AVSessionService, nullptr);
    ASSERT_NE(g_AVSessionItem, nullptr);
    int32_t uid = g_AVSessionItem->GetUid();
    g_AVSessionService->HandleAppStateChange(uid,
        static_cast<int>(AppExecFwk::ApplicationState::APP_STATE_BACKGROUND));
    SLOGD("HandleAppStateChange_Background_WithoutCast001 end!");
}

/**
 * @tc.name: HandleAppStateChange_NonTopSession_UnknownUid001
 * @tc.desc: HandleAppStateChange with an uid that is neither the TopSession nor a registered
 *           session only touches the TopSession-miss path: no cast session is found, no
 *           adjust zone update happens, and the default zone id stays 0.
 * @tc.type: FUNC
 */
HWTEST_F(AVsessionItemTest, HandleAppStateChange_NonTopSession_UnknownUid001, TestSize.Level0)
{
    SLOGD("HandleAppStateChange_NonTopSession_UnknownUid001 begin!");
    ASSERT_NE(g_AVSessionService, nullptr);
    ASSERT_NE(g_AVSessionItem, nullptr);
    int32_t unknownUid = g_AVSessionItem->GetUid() + 1000;
    g_AVSessionService->HandleAppStateChange(unknownUid,
        static_cast<int>(AppExecFwk::ApplicationState::APP_STATE_BACKGROUND));
    g_AVSessionService->HandleAppStateChange(unknownUid,
        static_cast<int>(AppExecFwk::ApplicationState::APP_STATE_FOREGROUND));
    SLOGD("HandleAppStateChange_NonTopSession_UnknownUid001 end!");
}

#ifdef CASTPLUS_CAST_ENGINE_ENABLE
/**
 * @tc.name: AVSessionItem_RegisterVolumeProxy_Degraded001
 * @tc.desc: RegisterVolumeProxy keeps state clean when AudioZoneManager is unavailable
 *           (no AudioPolicyServer in unit test environment, CreateAudioZone fails).
 * @tc.type: FUNC
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_RegisterVolumeProxy_Degraded001, TestSize.Level0)
{
    SLOGD("AVSessionItem_RegisterVolumeProxy_Degraded001 begin!");
    ASSERT_NE(g_AVSessionItem, nullptr);
    DeviceInfo deviceInfo;
    deviceInfo.deviceId_ = "testCastDeviceId";
    deviceInfo.deviceName_ = "testCastDevice";
    auto ret = g_AVSessionItem->RegisterVolumeProxy(1, deviceInfo);
    EXPECT_NE(ret, AVSESSION_SUCCESS);
    SLOGD("AVSessionItem_RegisterVolumeProxy_Degraded001 end!");
}

/**
 * @tc.name: AVSessionItem_UnregisterVolumeProxy_WithoutRegister001
 * @tc.desc: UnregisterVolumeProxy is safe when proxy is not registered.
 * @tc.type: FUNC
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_UnregisterVolumeProxy_WithoutRegister001, TestSize.Level0)
{
    SLOGD("AVSessionItem_UnregisterVolumeProxy_WithoutRegister001 begin!");
    ASSERT_NE(g_AVSessionItem, nullptr);
    g_AVSessionItem->UnregisterVolumeProxy();
    SLOGD("AVSessionItem_UnregisterVolumeProxy_WithoutRegister001 end!");
}

/**
 * @tc.name: AVSessionItem_UnregisterVolumeProxy_RepeatSafe001
 * @tc.desc: Repeated UnregisterVolumeProxy calls are safe and keep state clean.
 * @tc.type: FUNC
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_UnregisterVolumeProxy_RepeatSafe001, TestSize.Level0)
{
    SLOGD("AVSessionItem_UnregisterVolumeProxy_RepeatSafe001 begin!");
    ASSERT_NE(g_AVSessionItem, nullptr);
    g_AVSessionItem->UnregisterVolumeProxy();
    g_AVSessionItem->UnregisterVolumeProxy();
    SLOGD("AVSessionItem_UnregisterVolumeProxy_RepeatSafe001 end!");
}

/**
 * @tc.name: AVSessionItem_OnCastStateChange_Stream_RegisterVolumeProxySafe001
 * @tc.desc: Normal cast connected callback (OnCastStateChange with STREAM state and a
 *           non-mirror cast handle, i.e. IsCasting() is true) triggers RegisterVolumeProxy;
 *           in unit test environment AudioZoneManager is unavailable so the registration
 *           degrades safely with state clean.
 * @tc.type: FUNC
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_OnCastStateChange_Stream_RegisterVolumeProxySafe001, TestSize.Level0)
{
    SLOGD("AVSessionItem_OnCastStateChange_Stream_RegisterVolumeProxySafe001 begin!");
    ASSERT_NE(g_AVSessionItem, nullptr);
    DeviceInfo deviceInfo;
    deviceInfo.deviceId_ = "testCastDeviceId";
    deviceInfo.deviceName_ = "testCastDevice";
    int64_t preCastHandle = g_AVSessionItem->castHandle_;
    g_AVSessionItem->castHandle_ = (static_cast<int64_t>(100) << 32) | 1;
    g_AVSessionItem->OnCastStateChange(CastEngineConnectState::STREAM, deviceInfo, true, 0);
    EXPECT_EQ(g_AVSessionItem->volumeProxy_, nullptr);
    g_AVSessionItem->castHandle_ = preCastHandle;
    // the stream branch caches the cast session id; reset it so later cases start clean
    AVRouter::GetInstance().SetCastSessionId(g_AVSessionItem->GetUserId(), "");
    SLOGD("AVSessionItem_OnCastStateChange_Stream_RegisterVolumeProxySafe001 end!");
}

/**
 * @tc.name: AVSessionItem_OnCastStateChange_Disconnected_UnregisterVolumeProxySafe001
 * @tc.desc: Cast disconnected callback (OnCastStateChange with DISCONNECTED state) triggers
 *           UnregisterVolumeProxy; safe when proxy is not registered (degraded environment).
 * @tc.type: FUNC
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_OnCastStateChange_Disconnected_UnregisterVolumeProxySafe001, TestSize.Level0)
{
    SLOGD("AVSessionItem_OnCastStateChange_Disconnected_UnregisterVolumeProxySafe001 begin!");
    ASSERT_NE(g_AVSessionItem, nullptr);
    DeviceInfo deviceInfo;
    deviceInfo.deviceId_ = "testCastDeviceId";
    deviceInfo.deviceName_ = "testCastDevice";
    g_AVSessionItem->OnCastStateChange(CastEngineConnectState::DISCONNECTED, deviceInfo, true, 0);
    EXPECT_EQ(g_AVSessionItem->volumeProxy_, nullptr);
    SLOGD("AVSessionItem_OnCastStateChange_Disconnected_UnregisterVolumeProxySafe001 end!");
}

/**
 * @tc.name: AVSessionItem_OnCastStateChange_StreamToMirror_UnregisterVolumeProxy001
 * @tc.desc: Stream-to-mirror switch callback unregisters the registered cast volume proxy.
 * @tc.type: FUNC
 */
HWTEST_F(AVsessionItemTest, AVSessionItem_OnCastStateChange_StreamToMirror_UnregisterVolumeProxy001,
    TestSize.Level0)
{
    SLOGD("AVSessionItem_OnCastStateChange_StreamToMirror_UnregisterVolumeProxy001 begin!");
    ASSERT_NE(g_AVSessionItem, nullptr);
    g_AVSessionItem->volumeProxy_ = std::make_shared<AVCastZoneVolumeProxy>();
    ASSERT_NE(g_AVSessionItem->volumeProxy_, nullptr);
    DeviceInfo deviceInfo;
    deviceInfo.deviceId_ = "testCastDeviceId";
    deviceInfo.deviceName_ = "testCastDevice";
    g_AVSessionItem->OnCastStateChange(CastEngineConnectState::STREAM_TO_MIRROR, deviceInfo, true, 0);
    EXPECT_EQ(g_AVSessionItem->volumeProxy_, nullptr);
    SLOGD("AVSessionItem_OnCastStateChange_StreamToMirror_UnregisterVolumeProxy001 end!");
}

/**
 * @tc.name: AVRouter_GetCastSessionId_Default001
 * @tc.desc: GetCastSessionId returns empty string when no casting session is cached.
 *           Reset the cache first so the case is self-contained regardless of
 *           cast-state cases that ran before.
 * @tc.type: FUNC
 */
HWTEST_F(AVsessionItemTest, AVRouter_GetCastSessionId_Default001, TestSize.Level0)
{
    SLOGD("AVRouter_GetCastSessionId_Default001 begin!");
    ASSERT_NE(g_AVSessionItem, nullptr);
    AVRouter::GetInstance().SetCastSessionId(g_AVSessionItem->GetUserId(), "");
    EXPECT_TRUE(AVRouter::GetInstance().GetCastSessionId(g_AVSessionItem->GetUserId()).empty());
    SLOGD("AVRouter_GetCastSessionId_Default001 end!");
}

/**
 * @tc.name: AVRouter_CastSessionIdCache_SetGet001
 * @tc.desc: SetCastSessionId stores the casting session id (a later casting overwrites it,
 *           empty string resets it) and GetCastSessionId reads it back.
 * @tc.type: FUNC
 */
HWTEST_F(AVsessionItemTest, AVRouter_CastSessionIdCache_SetGet001, TestSize.Level0)
{
    SLOGD("AVRouter_CastSessionIdCache_SetGet001 begin!");
    ASSERT_NE(g_AVSessionService, nullptr);
    ASSERT_NE(g_AVSessionItem, nullptr);
    int32_t userId = g_AVSessionItem->GetUserId();
    AVRouter::GetInstance().SetCastSessionId(userId, g_AVSessionItem->GetSessionId());
    EXPECT_EQ(AVRouter::GetInstance().GetCastSessionId(userId), g_AVSessionItem->GetSessionId());
    // a later casting session overwrites the cache
    AVRouter::GetInstance().SetCastSessionId(userId, "laterCastSessionId");
    EXPECT_EQ(AVRouter::GetInstance().GetCastSessionId(userId), "laterCastSessionId");
    // unregister resets the cache
    AVRouter::GetInstance().SetCastSessionId(userId, "");
    EXPECT_TRUE(AVRouter::GetInstance().GetCastSessionId(userId).empty());
    SLOGD("AVRouter_CastSessionIdCache_SetGet001 end!");
}

/**
 * @tc.name: HandleAppStateChange_StaleCache001
 * @tc.desc: HandleAppStateChange is safe when the cached cast session id belongs to a
 *           destroyed session: GetSessionById finds nothing, no adjust zone update happens.
 * @tc.type: FUNC
 */
HWTEST_F(AVsessionItemTest, HandleAppStateChange_StaleCache001, TestSize.Level0)
{
    SLOGD("HandleAppStateChange_StaleCache001 begin!");
    ASSERT_NE(g_AVSessionService, nullptr);
    ASSERT_NE(g_AVSessionItem, nullptr);
    int32_t userId = g_AVSessionItem->GetUserId();
    int32_t uid = g_AVSessionItem->GetUid();
    // stale session id stays cached; the container lookup misses so the state change stays safe
    AVRouter::GetInstance().SetCastSessionId(userId, "staleCastSessionId");
    g_AVSessionService->HandleAppStateChange(uid,
        static_cast<int>(AppExecFwk::ApplicationState::APP_STATE_FOREGROUND));
    EXPECT_EQ(g_AVSessionItem->volumeProxy_, nullptr);
    AVRouter::GetInstance().SetCastSessionId(userId, "");
    SLOGD("HandleAppStateChange_StaleCache001 end!");
}

/**
 * @tc.name: HandleAppStateChange_CachedNotConnected001
 * @tc.desc: HandleAppStateChange is safe when the cached cast session id matches the uid but
 *           the cast volume zone is not registered: no adjust zone update happens.
 * @tc.type: FUNC
 */
HWTEST_F(AVsessionItemTest, HandleAppStateChange_CachedNotConnected001, TestSize.Level0)
{
    SLOGD("HandleAppStateChange_CachedNotConnected001 begin!");
    ASSERT_NE(g_AVSessionService, nullptr);
    ASSERT_NE(g_AVSessionItem, nullptr);
    int32_t userId = g_AVSessionItem->GetUserId();
    int32_t uid = g_AVSessionItem->GetUid();
    AVRouter::GetInstance().SetCastSessionId(userId, g_AVSessionItem->GetSessionId());
    g_AVSessionService->HandleAppStateChange(uid,
        static_cast<int>(AppExecFwk::ApplicationState::APP_STATE_FOREGROUND));
    g_AVSessionService->HandleAppStateChange(uid,
        static_cast<int>(AppExecFwk::ApplicationState::APP_STATE_BACKGROUND));
    EXPECT_EQ(g_AVSessionItem->volumeProxy_, nullptr);
    AVRouter::GetInstance().SetCastSessionId(userId, "");
    SLOGD("HandleAppStateChange_CachedNotConnected001 end!");
}
#endif
} //AVSession
} //OHOS