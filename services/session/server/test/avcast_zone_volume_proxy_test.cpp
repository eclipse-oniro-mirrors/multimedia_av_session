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

#include "avcast_control_command.h"
#include "avcast_zone_volume_proxy.h"
#include "avsession_errors.h"
#include "i_avcast_controller_proxy.h"
#include "int_wrapper.h"
#include "want_params.h"

using namespace testing::ext;
using namespace OHOS::AVSession;

namespace OHOS {
namespace AVSession {

class MockCastControllerProxy : public IAVCastControllerProxy {
public:
    void Release() override {}
    int32_t RegisterControllerListener(
        const std::shared_ptr<IAVCastControllerProxyListener> listener) override
    {
        registeredListener_ = listener;
        registerCount_++;
        return AVSESSION_SUCCESS;
    }
    int32_t UnRegisterControllerListener(
        const std::shared_ptr<IAVCastControllerProxyListener> listener) override
    {
        if (registeredListener_ == listener) {
            registeredListener_ = nullptr;
        }
        unregisterCount_++;
        return AVSESSION_SUCCESS;
    }
    AVQueueItem GetCurrentItem() override { return AVQueueItem(); }
    int32_t RefreshCurrentAVQueueItem(const AVQueueItem& avQueueItem) override { return 0; }
    int32_t UpdateMediaInfo(const AVQueueItem& avQueueItem) override { return 0; }
    int32_t Start(const AVQueueItem& avQueueItem) override { return 0; }
    int32_t Prepare(const AVQueueItem& avQueueItem) override { return 0; }
    void SendControlCommand(const AVCastControlCommand cmd) override
    {
        receivedCmd_ = cmd.GetCommand();
        int32_t volume = 0;
        if (cmd.GetVolume(volume) == AVSESSION_SUCCESS) {
            receivedVolume_ = volume;
        }
        receivedCount_++;
    }
    void SendCustomData(const std::string& customData) override {}
    int32_t GetDuration(int32_t& duration) override { return 0; }
    int32_t GetCastAVPlaybackState(AVPlaybackState& avPlaybackState) override { return 0; }
    int32_t GetSupportedDecoders(std::vector<std::string>& decoderTypes) override { return 0; }
    int32_t GetRecommendedResolutionLevel(std::string& decoderType, ResolutionLevel& resolutionLevel)
        override { return 0; }
    int32_t GetSupportedHdrCapabilities(std::vector<HDRFormat>& hdrFormats) override { return 0; }
    int32_t GetSupportedPlaySpeeds(std::vector<float>& playSpeeds) override { return 0; }
    int32_t SetValidAbility(const std::vector<int32_t>& validAbilityList) override { return 0; }
    int32_t GetValidAbility(std::vector<int32_t>& validAbilityList) override { return 0; }
    int32_t SetDisplaySurface(std::string& surfaceId) override { return 0; }
    int32_t ProcessMediaKeyResponse(const std::string& assetId,
        const std::vector<uint8_t>& response) override { return 0; }
    void SetSessionCallbackForCastCap(const std::function<void(bool, bool)>& callback) override {}
    void SetSpid(uint32_t spid) override {}

    int32_t receivedCmd_ = AVCastControlCommand::CAST_CONTROL_CMD_INVALID;
    int32_t receivedVolume_ = -1;
    int32_t receivedCount_ = 0;
    int32_t registerCount_ = 0;
    int32_t unregisterCount_ = 0;
    std::shared_ptr<IAVCastControllerProxyListener> registeredListener_ = nullptr;
};

static void BuildVolumeBroadcastState(AVPlaybackState& state, int32_t volume, int32_t maxCastVolume)
{
    state.SetVolume(volume);
    auto extras = std::make_shared<AAFwk::WantParams>();
    extras->SetParam("maxCastVolume", AAFwk::Integer::Box(maxCastVolume));
    state.SetExtras(extras);
}

/**
 * @tc.name  : AVCastZoneVolumeProxy_SetSystemVolume_ForwardToCast001
 * @tc.number: AVCastZoneVolumeProxy_SetSystemVolume_ForwardToCast001
 * @tc.desc  : SetSystemVolume converts volume level to cast volume and forwards SET_VOLUME command.
 */
static HWTEST(AVCastZoneVolumeProxyTest, SetSystemVolume_ForwardToCast001, TestSize.Level0)
{
    auto proxy = std::make_shared<AVCastZoneVolumeProxy>();
    auto controller = std::make_shared<MockCastControllerProxy>();
    proxy->SetVolumeRange(15, 15);
    proxy->SetCastController(controller);
    // registration-time zone default volume push is dropped by the initial push guard
    proxy->SetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, 3);
    proxy->SetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, 5);
    EXPECT_EQ(controller->receivedCount_, 1);
    EXPECT_EQ(controller->receivedCmd_, AVCastControlCommand::CAST_CONTROL_CMD_SET_VOLUME);
    EXPECT_EQ(controller->receivedVolume_, 5);
}

/**
 * @tc.name  : AVCastZoneVolumeProxy_SetSystemVolume_VolumeMapping001
 * @tc.number: AVCastZoneVolumeProxy_SetSystemVolume_VolumeMapping001
 * @tc.desc  : SetSystemVolume maps volume level 5 (max 15) to cast volume 33 (max 100).
 */
static HWTEST(AVCastZoneVolumeProxyTest, SetSystemVolume_VolumeMapping001, TestSize.Level0)
{
    auto proxy = std::make_shared<AVCastZoneVolumeProxy>();
    auto controller = std::make_shared<MockCastControllerProxy>();
    proxy->SetVolumeRange(15, 100);
    proxy->SetCastController(controller);
    // registration-time zone default volume push is dropped by the initial push guard
    proxy->SetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, 3);
    proxy->SetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, 5);
    EXPECT_EQ(controller->receivedCount_, 1);
    EXPECT_EQ(controller->receivedVolume_, 33);
}

/**
 * @tc.name  : AVCastZoneVolumeProxy_SetSystemVolumeDegree_NotForward001
 * @tc.number: AVCastZoneVolumeProxy_SetSystemVolumeDegree_NotForward001
 * @tc.desc  : SetSystemVolumeDegree default empty implementation does not forward to cast.
 */
static HWTEST(AVCastZoneVolumeProxyTest, SetSystemVolumeDegree_NotForward001, TestSize.Level0)
{
    auto proxy = std::make_shared<AVCastZoneVolumeProxy>();
    auto controller = std::make_shared<MockCastControllerProxy>();
    proxy->SetVolumeRange(15, 15);
    proxy->SetCastController(controller);
    proxy->SetSystemVolumeDegree(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, 50);
    EXPECT_EQ(controller->receivedCount_, 0);
}

/**
 * @tc.name  : AVCastZoneVolumeProxy_SetSystemVolume_SkipWhenSynced001
 * @tc.number: AVCastZoneVolumeProxy_SetSystemVolume_SkipWhenSynced001
 * @tc.desc  : SetSystemVolume skips forwarding when volume equals lastSyncedVolume from OnVolumeChanged.
 */
static HWTEST(AVCastZoneVolumeProxyTest, SetSystemVolume_SkipWhenSynced001, TestSize.Level0)
{
    auto proxy = std::make_shared<AVCastZoneVolumeProxy>();
    auto controller = std::make_shared<MockCastControllerProxy>();
    proxy->SetVolumeRange(15, 100);
    proxy->SetCastController(controller);
    // OnVolumeChanged(60, 100) converts cast volume 60 to volume level 60 * 15 / 100 = 9.
    proxy->OnVolumeChanged(60, 100);
    // SetSystemVolume(9) equals lastSyncedVolume_ (9), loop from reverse sync, skip forwarding.
    proxy->SetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, 9);
    EXPECT_EQ(controller->receivedCount_, 0);
}

/**
 * @tc.name  : AVCastZoneVolumeProxy_SetSystemVolume_NonMusicType_NoForward001
 * @tc.number: AVCastZoneVolumeProxy_SetSystemVolume_NonMusicType_NoForward001
 * @tc.desc  : SetSystemVolume with non-media volume types (ring/voice call/alarm) is NOT forwarded
 *             to the cast device; only media volume (STREAM_MUSIC) is forwarded. Covers BR-4/AC-4.3:
 *             non-media volume adjustment during casting always stays local.
 */
static HWTEST(AVCastZoneVolumeProxyTest, SetSystemVolume_NonMusicType_NoForward001, TestSize.Level0)
{
    auto proxy = std::make_shared<AVCastZoneVolumeProxy>();
    auto controller = std::make_shared<MockCastControllerProxy>();
    proxy->SetVolumeRange(15, 15);
    proxy->SetCastController(controller);
    proxy->SetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_RING, 5);
    proxy->SetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_VOICE_CALL, 8);
    proxy->SetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_ALARM, 3);
    EXPECT_EQ(controller->receivedCount_, 0);
    // registration-time zone default volume push (first mismatching music callback) is
    // dropped by the initial push guard
    proxy->SetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, 3);
    EXPECT_EQ(controller->receivedCount_, 0);
    // media type is still forwarded, the filter does not over-block
    proxy->SetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, 5);
    EXPECT_EQ(controller->receivedCount_, 1);
    EXPECT_EQ(controller->receivedCmd_, AVCastControlCommand::CAST_CONTROL_CMD_SET_VOLUME);
    EXPECT_EQ(controller->receivedVolume_, 5);
}

/**
 * @tc.name  : AVCastZoneVolumeProxy_GetSystemVolume_ReturnLastSynced001
 * @tc.number: AVCastZoneVolumeProxy_GetSystemVolume_ReturnLastSynced001
 * @tc.desc  : GetSystemVolume returns the last synced volume level.
 */
static HWTEST(AVCastZoneVolumeProxyTest, GetSystemVolume_ReturnLastSynced001, TestSize.Level0)
{
    auto proxy = std::make_shared<AVCastZoneVolumeProxy>();
    proxy->SetVolumeRange(15, 100);
    proxy->OnVolumeChanged(60, 100);
    EXPECT_EQ(proxy->GetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC), 9);
}

/**
 * @tc.name  : AVCastZoneVolumeProxy_CastVolumeListener_SyncOnStateChange001
 * @tc.number: AVCastZoneVolumeProxy_CastVolumeListener_SyncOnStateChange001
 * @tc.desc  : SetCastController registers the sync listener on the cast controller; sink-side
 *             volume broadcast (OnCastPlaybackStateChange with volume + maxCastVolume extras)
 *             is converted to volume level and stored as last synced volume.
 */
static HWTEST(AVCastZoneVolumeProxyTest, CastVolumeListener_SyncOnStateChange001, TestSize.Level0)
{
    auto proxy = std::make_shared<AVCastZoneVolumeProxy>();
    auto controller = std::make_shared<MockCastControllerProxy>();
    proxy->SetVolumeRange(15, 100);
    proxy->SetCastController(controller);
    EXPECT_EQ(controller->registerCount_, 1);
    ASSERT_NE(controller->registeredListener_, nullptr);
    AVPlaybackState state;
    BuildVolumeBroadcastState(state, 60, 100);
    controller->registeredListener_->OnCastPlaybackStateChange(state);
    // 60 * 15 / 100 = 9
    EXPECT_EQ(proxy->GetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC), 9);
}

/**
 * @tc.name  : AVCastZoneVolumeProxy_CastVolumeListener_AvoidLoop001
 * @tc.number: AVCastZoneVolumeProxy_CastVolumeListener_AvoidLoop001
 * @tc.desc  : After sink-side sync broadcast, the audio_framework callback SetSystemVolume with
 *             the same level is NOT forwarded back to the cast device (loop avoidance).
 */
static HWTEST(AVCastZoneVolumeProxyTest, CastVolumeListener_AvoidLoop001, TestSize.Level0)
{
    auto proxy = std::make_shared<AVCastZoneVolumeProxy>();
    auto controller = std::make_shared<MockCastControllerProxy>();
    proxy->SetVolumeRange(15, 100);
    proxy->SetCastController(controller);
    ASSERT_NE(controller->registeredListener_, nullptr);
    AVPlaybackState state;
    BuildVolumeBroadcastState(state, 60, 100);
    controller->registeredListener_->OnCastPlaybackStateChange(state);
    // reverse sync from audio_framework with the same level 9 (= 60 * 15 / 100), skip forwarding
    proxy->SetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, 9);
    EXPECT_EQ(controller->receivedCount_, 0);
}

/**
 * @tc.name  : AVCastZoneVolumeProxy_CastVolumeListener_MaxVolumeRefresh001
 * @tc.number: AVCastZoneVolumeProxy_CastVolumeListener_MaxVolumeRefresh001
 * @tc.desc  : Sink-side broadcast refreshes maxCastVolume range; forward conversion
 *             (level to cast volume) uses the refreshed actual device range.
 */
static HWTEST(AVCastZoneVolumeProxyTest, CastVolumeListener_MaxVolumeRefresh001, TestSize.Level0)
{
    auto proxy = std::make_shared<AVCastZoneVolumeProxy>();
    auto controller = std::make_shared<MockCastControllerProxy>();
    proxy->SetVolumeRange(15, 100);
    proxy->SetCastController(controller);
    ASSERT_NE(controller->registeredListener_, nullptr);
    AVPlaybackState state;
    BuildVolumeBroadcastState(state, 100, 200);
    controller->registeredListener_->OnCastPlaybackStateChange(state);
    // 100 * 15 / 200 = 7
    EXPECT_EQ(proxy->GetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC), 7);
    // registration-time zone default volume push (3 != 7) is dropped by the initial push guard
    proxy->SetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, 3);
    EXPECT_EQ(controller->receivedCount_, 0);
    // forward conversion with refreshed maxCastVolume 200: 8 * 200 / 15 = 106
    proxy->SetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, 8);
    EXPECT_EQ(controller->receivedCount_, 1);
    EXPECT_EQ(controller->receivedVolume_, 106);
}

/**
 * @tc.name  : AVCastZoneVolumeProxy_CastVolumeListener_NonVolumeBroadcast001
 * @tc.number: AVCastZoneVolumeProxy_CastVolumeListener_NonVolumeBroadcast001
 * @tc.desc  : State broadcasts without maxCastVolume extras (e.g. play state change) do not
 *             trigger volume sync.
 */
static HWTEST(AVCastZoneVolumeProxyTest, CastVolumeListener_NonVolumeBroadcast001, TestSize.Level0)
{
    auto proxy = std::make_shared<AVCastZoneVolumeProxy>();
    auto controller = std::make_shared<MockCastControllerProxy>();
    proxy->SetVolumeRange(15, 100);
    proxy->SetCastController(controller);
    ASSERT_NE(controller->registeredListener_, nullptr);
    AVPlaybackState state;
    state.SetState(1); // play state change broadcast, no volume extras
    controller->registeredListener_->OnCastPlaybackStateChange(state);
    EXPECT_EQ(proxy->GetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC), -1);
    state.SetVolume(30); // volume set but still no maxCastVolume extras
    controller->registeredListener_->OnCastPlaybackStateChange(state);
    EXPECT_EQ(proxy->GetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC), -1);
}

/**
 * @tc.name  : AVCastZoneVolumeProxy_InitialStateSync001
 * @tc.number: AVCastZoneVolumeProxy_InitialStateSync001
 * @tc.desc  : Registration-time initial sync: SyncVolumeFromCastState with the cast playback
 *             state read at registration initializes lastSyncedVolume_ and the loop-avoidance
 *             baseline before any sink-side broadcast arrives.
 */
static HWTEST(AVCastZoneVolumeProxyTest, InitialStateSync001, TestSize.Level0)
{
    auto proxy = std::make_shared<AVCastZoneVolumeProxy>();
    proxy->SetVolumeRange(15, 100);
    AVPlaybackState state;
    BuildVolumeBroadcastState(state, 60, 100);
    proxy->SyncVolumeFromCastState(state);
    // 60 * 15 / 100 = 9: initialized before any sink broadcast arrives
    EXPECT_EQ(proxy->GetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC), 9);
    // audio_framework callback with the same level is skipped (loop-avoidance baseline already
    // correct at registration time), safe without a bound controller.
    proxy->SetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, 9);
    EXPECT_EQ(proxy->GetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC), 9);
}

/**
 * @tc.name  : AVCastZoneVolumeProxy_InitialAudioPushGuard_DropZoneDefaultPush001
 * @tc.number: AVCastZoneVolumeProxy_InitialAudioPushGuard_DropZoneDefaultPush001
 * @tc.desc  : audio_framework pushes its zone default volume once right after the proxy is
 *             registered (EnableSystemVolumeProxy -> InitAudioZoneVolume -> zone volume sync);
 *             the first mismatching SetSystemVolume of this proxy is dropped (not
 *             forwarded to cast), and later callbacks (user key steps) pass through.
 */
static HWTEST(AVCastZoneVolumeProxyTest, InitialAudioPushGuard_DropZoneDefaultPush001, TestSize.Level0)
{
    auto proxy = std::make_shared<AVCastZoneVolumeProxy>();
    auto controller = std::make_shared<MockCastControllerProxy>();
    proxy->SetVolumeRange(15, 100);
    proxy->SetCastController(controller);
    proxy->SetZoneInfo(1, 100);
    AVPlaybackState state;
    BuildVolumeBroadcastState(state, 60, 100);
    proxy->SyncVolumeFromCastState(state);
    // zone default push (3 != 9) is dropped, cast volume untouched
    proxy->SetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, 3);
    EXPECT_EQ(controller->receivedCount_, 0);
    // user key step (10 != 9) passes through: 10 * 100 / 15 = 66
    proxy->SetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, 10);
    EXPECT_EQ(controller->receivedCount_, 1);
    EXPECT_EQ(controller->receivedVolume_, 66);
}

/**
 * @tc.name  : AVCastZoneVolumeProxy_InitialAudioPushGuard_EchoNotConsume001
 * @tc.number: AVCastZoneVolumeProxy_InitialAudioPushGuard_EchoNotConsume001
 * @tc.desc  : The same-value echo of the registration-time initial sync (SetVolumeForZone
 *             loop-back, == lastSyncedVolume) is skipped by the loop-avoidance check without
 *             consuming the initial push guard, so the subsequent zone default push is still
 *             dropped and the next user key step passes through.
 */
static HWTEST(AVCastZoneVolumeProxyTest, InitialAudioPushGuard_EchoNotConsume001, TestSize.Level0)
{
    auto proxy = std::make_shared<AVCastZoneVolumeProxy>();
    auto controller = std::make_shared<MockCastControllerProxy>();
    proxy->SetVolumeRange(15, 100);
    proxy->SetCastController(controller);
    proxy->SetZoneInfo(1, 100);
    AVPlaybackState state;
    BuildVolumeBroadcastState(state, 60, 100);
    proxy->SyncVolumeFromCastState(state);
    // initial sync echo (9 == lastSyncedVolume) skipped by loop-avoidance, guard not consumed
    proxy->SetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, 9);
    EXPECT_EQ(controller->receivedCount_, 0);
    // zone default push (3 != 9) still dropped by the guard
    proxy->SetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, 3);
    EXPECT_EQ(controller->receivedCount_, 0);
    // user key step passes through: 10 * 100 / 15 = 66
    proxy->SetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, 10);
    EXPECT_EQ(controller->receivedCount_, 1);
    EXPECT_EQ(controller->receivedVolume_, 66);
}

/**
 * @tc.name  : AVCastZoneVolumeProxy_UnbindCastController_UnregisterListener001
 * @tc.number: AVCastZoneVolumeProxy_UnbindCastController_UnregisterListener001
 * @tc.desc  : UnbindCastController unregisters the listener from the cast controller and is
 *             safe to call repeatedly.
 */
static HWTEST(AVCastZoneVolumeProxyTest, UnbindCastController_UnregisterListener001, TestSize.Level0)
{
    auto proxy = std::make_shared<AVCastZoneVolumeProxy>();
    auto controller = std::make_shared<MockCastControllerProxy>();
    proxy->SetCastController(controller);
    EXPECT_EQ(controller->registerCount_, 1);
    ASSERT_NE(controller->registeredListener_, nullptr);
    proxy->UnbindCastController();
    EXPECT_EQ(controller->unregisterCount_, 1);
    EXPECT_EQ(controller->registeredListener_, nullptr);
    proxy->UnbindCastController(); // repeated unbind is safe, no extra unregister call
    EXPECT_EQ(controller->unregisterCount_, 1);
    // forward path after unbind does not reach the cast device
    proxy->SetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, 5);
    EXPECT_EQ(controller->receivedCount_, 0);
}
} // namespace AVSession
} // namespace OHOS
