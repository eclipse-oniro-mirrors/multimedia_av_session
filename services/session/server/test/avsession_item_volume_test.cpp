/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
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
#include <memory>

#include "accesstoken_kit.h"
#include "nativetoken_kit.h"
#include "token_setproc.h"
#include "avcast_zone_volume_proxy.h"
#include "avsession_errors.h"
#include "avsession_info.h"
#include "migrate_avsession_server.h"
#define private public
#define protected public
#include "avsession_item.h"
#include "avsession_log.h"
#include "avsession_service.h"
#undef protected
#undef private
#include "int_wrapper.h"
#include "system_ability_definition.h"

using namespace testing::ext;
using namespace OHOS::AVSession;

namespace OHOS {
namespace AVSession {

static char g_testSessionTag[] = "test";
static char g_testAnotherBundleName[] = "testAnother.ohos.avsession";
static char g_testAnotherAbilityName[] = "testAnother.ability";
static std::shared_ptr<AVSessionService> g_AVSessionService {nullptr};
static std::shared_ptr<MigrateAVSessionServer> g_MigrateAVSessionServer {nullptr};
static OHOS::sptr<AVSessionItem> g_AVSessionItem {nullptr};

class AVSessionItemVolumeTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();
};

void AVSessionItemVolumeTest::SetUpTestCase()
{
    SLOGI("AVSessionItemVolumeTest SetUpTestCase begin");
    g_MigrateAVSessionServer = std::make_shared<MigrateAVSessionServer>();
    g_AVSessionService = std::make_shared<AVSessionService>(OHOS::AVSESSION_SERVICE_ID, true);
    SLOGI("AVSessionItemVolumeTest service constructed, ptr=%{public}d", g_AVSessionService != nullptr);
    OHOS::AppExecFwk::ElementName elementName;
    elementName.SetBundleName(g_testAnotherBundleName);
    elementName.SetAbilityName(g_testAnotherAbilityName);
    g_AVSessionItem = g_AVSessionService->CreateSessionInner(g_testSessionTag,
        AVSession::SESSION_TYPE_AUDIO, false, elementName);
    SLOGI("AVSessionItemVolumeTest session result, ptr=%{public}d", g_AVSessionItem != nullptr);
}

void AVSessionItemVolumeTest::TearDownTestCase()
{
    SLOGI("AVSessionItemVolumeTest TearDownTestCase");
    if (g_AVSessionItem != nullptr) {
        g_AVSessionService->HandleSessionRelease(g_AVSessionItem->GetSessionId());
        g_AVSessionItem->Destroy();
        g_AVSessionItem = nullptr;
    }
}

void AVSessionItemVolumeTest::SetUp()
{}

void AVSessionItemVolumeTest::TearDown()
{}

/**
 * @tc.name  : AVSessionItem_RegisterVolumeProxy_Degraded001
 * @tc.number: AVSessionItem_RegisterVolumeProxy_Degraded001
 * @tc.desc  : RegisterVolumeProxy keeps state clean when AudioZoneManager is unavailable
 *             (no AudioPolicyServer in unit test environment, CreateAudioZone fails).
 */
static HWTEST(AVSessionItemVolumeTest, RegisterVolumeProxy_Degraded001, TestSize.Level0)
{
    ASSERT_NE(g_AVSessionItem, nullptr);
    DeviceInfo deviceInfo;
    deviceInfo.deviceId_ = "testCastDeviceId";
    deviceInfo.deviceName_ = "testCastDevice";
    auto ret = g_AVSessionItem->RegisterVolumeProxy(1, deviceInfo);
    EXPECT_NE(ret, AVSESSION_SUCCESS);
    EXPECT_EQ(g_AVSessionItem->audioZoneId_, 0);
    EXPECT_EQ(g_AVSessionItem->volumeProxy_, nullptr);
    EXPECT_EQ(g_AVSessionItem->castDeviceDescriptor_, nullptr);
}

/**
 * @tc.name  : AVSessionItem_UnregisterVolumeProxy_WithoutRegister001
 * @tc.number: AVSessionItem_UnregisterVolumeProxy_WithoutRegister001
 * @tc.desc  : UnregisterVolumeProxy is safe when proxy is not registered.
 */
static HWTEST(AVSessionItemVolumeTest, UnregisterVolumeProxy_WithoutRegister001, TestSize.Level0)
{
    ASSERT_NE(g_AVSessionItem, nullptr);
    g_AVSessionItem->UnregisterVolumeProxy();
    EXPECT_EQ(g_AVSessionItem->audioZoneId_, 0);
    EXPECT_EQ(g_AVSessionItem->volumeProxy_, nullptr);
}

/**
 * @tc.name  : AVSessionItem_UnregisterVolumeProxy_RepeatSafe001
 * @tc.number: AVSessionItem_UnregisterVolumeProxy_RepeatSafe001
 * @tc.desc  : Repeated UnregisterVolumeProxy calls are safe and keep state clean.
 */
static HWTEST(AVSessionItemVolumeTest, UnregisterVolumeProxy_RepeatSafe001, TestSize.Level0)
{
    ASSERT_NE(g_AVSessionItem, nullptr);
    g_AVSessionItem->UnregisterVolumeProxy();
    g_AVSessionItem->UnregisterVolumeProxy();
    EXPECT_EQ(g_AVSessionItem->audioZoneId_, 0);
    EXPECT_EQ(g_AVSessionItem->volumeProxy_, nullptr);
}

/**
 * @tc.name  : AVSessionItem_OnCastStateChange_Stream_RegisterVolumeProxySafe001
 * @tc.number: AVSessionItem_OnCastStateChange_Stream_RegisterVolumeProxySafe001
 * @tc.desc  : Cast connected callback (OnDeviceState -> OnCastStateChange with STREAM state,
 *             i.e. cast link established) triggers RegisterVolumeProxy; in unit test environment
 *             AudioZoneManager is unavailable so the registration degrades safely with state clean.
 */
static HWTEST(AVSessionItemVolumeTest, OnCastStateChange_Stream_RegisterVolumeProxySafe001, TestSize.Level0)
{
    ASSERT_NE(g_AVSessionItem, nullptr);
    DeviceInfo deviceInfo;
    deviceInfo.deviceId_ = "testCastDeviceId";
    deviceInfo.deviceName_ = "testCastDevice";
    g_AVSessionItem->OnCastStateChange(CastEngineConnectState::STREAM, deviceInfo, true, 0);
    EXPECT_EQ(g_AVSessionItem->audioZoneId_, 0);
    EXPECT_EQ(g_AVSessionItem->volumeProxy_, nullptr);
    EXPECT_EQ(g_AVSessionItem->castDeviceDescriptor_, nullptr);
}

/**
 * @tc.name  : AVSessionItem_OnCastStateChange_Disconnected_UnregisterVolumeProxySafe001
 * @tc.number: AVSessionItem_OnCastStateChange_Disconnected_UnregisterVolumeProxySafe001
 * @tc.desc  : Cast disconnected callback (OnCastStateChange with DISCONNECTED state) triggers
 *             UnregisterVolumeProxy; safe when proxy is not registered (degraded environment).
 */
static HWTEST(AVSessionItemVolumeTest, OnCastStateChange_Disconnected_UnregisterVolumeProxySafe001, TestSize.Level0)
{
    ASSERT_NE(g_AVSessionItem, nullptr);
    DeviceInfo deviceInfo;
    deviceInfo.deviceId_ = "testCastDeviceId";
    deviceInfo.deviceName_ = "testCastDevice";
    g_AVSessionItem->OnCastStateChange(CastEngineConnectState::DISCONNECTED, deviceInfo, true, 0);
    EXPECT_EQ(g_AVSessionItem->audioZoneId_, 0);
    EXPECT_EQ(g_AVSessionItem->volumeProxy_, nullptr);
}
} // namespace AVSession
} // namespace OHOS
