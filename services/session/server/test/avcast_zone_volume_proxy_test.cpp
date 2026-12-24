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

static void BuildVolumeBroadcastState(AVPlaybackState& state, int32_t volume, int32_t maxCastVolume)
{
    state.SetVolume(volume);
    auto extras = std::make_shared<AAFwk::WantParams>();
    extras->SetParam("maxCastVolume", AAFwk::Integer::Box(maxCastVolume));
    state.SetExtras(extras);
}

class MockCastControllerProxy : public IAVCastControllerProxy {
public:
    void Release() override {}
    int32_t RegisterControllerListener(
        const std::shared_ptr<IAVCastControllerProxyListener> listener) override
    {
        if (registerResult_ != AVSESSION_SUCCESS) {
            return registerResult_;
        }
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
        TriggerSinkReply(volume);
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

    // simulate the cast sink confirming the pushed volume, optionally clamped by the sink
    void TriggerSinkReply(int32_t pushedVolume)
    {
        if (!autoReply_ || registeredListener_ == nullptr) {
            return;
        }
        int32_t reply = replyVolume_ >= 0 ? replyVolume_ : pushedVolume;
        AVPlaybackState state;
        BuildVolumeBroadcastState(state, reply, AVCastZoneVolumeProxy::maxVolumeDegree);
        registeredListener_->OnCastPlaybackStateChange(state);
    }

    int32_t receivedCmd_ = AVCastControlCommand::CAST_CONTROL_CMD_INVALID;
    int32_t receivedVolume_ = -1;
    int32_t receivedCount_ = 0;
    int32_t registerCount_ = 0;
    int32_t registerResult_ = AVSESSION_SUCCESS;
    int32_t unregisterCount_ = 0;
    bool autoReply_ = true;
    int32_t replyVolume_ = -1;
    std::shared_ptr<IAVCastControllerProxyListener> registeredListener_ = nullptr;
};

// consumes the one-shot registration push guard so later calls act as real key presses
static void ConsumePushGuard(const std::shared_ptr<AVCastZoneVolumeProxy>& proxy)
{
    proxy->SetSystemVolumeDegree(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, 1);
}

/**
 * @tc.name  : AVCastZoneVolumeProxy_SetSystemVolumeDegree_ForwardToCast001
 * @tc.number: AVCastZoneVolumeProxy_SetSystemVolumeDegree_ForwardToCast001
 * @tc.desc  : SetSystemVolumeDegree forwards the key degree to cast without any conversion
 *             and without any write-back to audio.
 */
static HWTEST(AVCastZoneVolumeProxyTest, SetSystemVolumeDegree_ForwardToCast001, TestSize.Level0)
{
    auto proxy = std::make_shared<AVCastZoneVolumeProxy>();
    auto controller = std::make_shared<MockCastControllerProxy>();
    proxy->SetCastController(controller);
    ConsumePushGuard(proxy);
    proxy->SetSystemVolumeDegree(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, 50);
    EXPECT_EQ(controller->receivedCount_, 1);
    EXPECT_EQ(controller->receivedCmd_, AVCastControlCommand::CAST_CONTROL_CMD_SET_VOLUME);
    EXPECT_EQ(controller->receivedVolume_, 50);
}

/**
 * @tc.name  : AVCastZoneVolumeProxy_SetSystemVolumeDegree_NonMusicType_NoForward001
 * @tc.number: AVCastZoneVolumeProxy_SetSystemVolumeDegree_NonMusicType_NoForward001
 * @tc.desc  : Non-media volume types (ring/voice call/alarm) are NOT forwarded to the cast
 *             device; only media volume (STREAM_MUSIC) is forwarded.
 */
static HWTEST(AVCastZoneVolumeProxyTest, SetSystemVolumeDegree_NonMusicType_NoForward001, TestSize.Level0)
{
    auto proxy = std::make_shared<AVCastZoneVolumeProxy>();
    auto controller = std::make_shared<MockCastControllerProxy>();
    proxy->SetCastController(controller);
    ConsumePushGuard(proxy);
    proxy->SetSystemVolumeDegree(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_RING, 5);
    proxy->SetSystemVolumeDegree(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_VOICE_CALL, 8);
    proxy->SetSystemVolumeDegree(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_ALARM, 3);
    EXPECT_EQ(controller->receivedCount_, 0);
    proxy->SetSystemVolumeDegree(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, 50);
    EXPECT_EQ(controller->receivedCount_, 1);
    EXPECT_EQ(controller->receivedVolume_, 50);
}

/**
 * @tc.name  : AVCastZoneVolumeProxy_SetSystemVolumeDegree_RangeCheck001
 * @tc.number: AVCastZoneVolumeProxy_SetSystemVolumeDegree_RangeCheck001
 * @tc.desc  : Degree values out of 0~100 range are rejected and never forwarded.
 */
static HWTEST(AVCastZoneVolumeProxyTest, SetSystemVolumeDegree_RangeCheck001, TestSize.Level0)
{
    auto proxy = std::make_shared<AVCastZoneVolumeProxy>();
    auto controller = std::make_shared<MockCastControllerProxy>();
    proxy->SetCastController(controller);
    proxy->SetSystemVolumeDegree(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, -1);
    proxy->SetSystemVolumeDegree(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, 101);
    EXPECT_EQ(controller->receivedCount_, 0);
}

/**
 * @tc.name  : AVCastZoneVolumeProxy_OnVolumeChanged_SilentSave001
 * @tc.number: AVCastZoneVolumeProxy_OnVolumeChanged_SilentSave001
 * @tc.desc  : Sink-reported degrees (e.g. the sink device adjusted its own volume, only
 *             the cast callback arrives) are saved back silently so audio keeps the
 *             applied value; a later key press is still forwarded and steps from the
 *             sink-applied value.
 */
static HWTEST(AVCastZoneVolumeProxyTest, OnVolumeChanged_SilentSave001, TestSize.Level0)
{
    auto proxy = std::make_shared<AVCastZoneVolumeProxy>();
    auto controller = std::make_shared<MockCastControllerProxy>();
    controller->autoReply_ = false;
    proxy->SetCastController(controller);
    ConsumePushGuard(proxy);
    // sink adjusted its own volume to 70: silent save, no cast command is sent
    AVPlaybackState state;
    BuildVolumeBroadcastState(state, 70, 100);
    proxy->SyncVolumeFromCastState(state);
    EXPECT_EQ(controller->receivedCount_, 0);
    EXPECT_EQ(proxy->GetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC), 70);
    // real key press after the sink change: still forwarded (silent save takes no baseline)
    proxy->SetSystemVolumeDegree(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, 80);
    EXPECT_EQ(controller->receivedCount_, 1);
    EXPECT_EQ(controller->receivedVolume_, 80);
}

/**
 * @tc.name  : AVCastZoneVolumeProxy_SetDegreeToAudio_NoDirectCastSend001
 * @tc.number: AVCastZoneVolumeProxy_SetDegreeToAudio_NoDirectCastSend001
 * @tc.desc  : The command routing entry never sends to cast directly: out-of-range
 *             degrees and a missing audio zone are dropped by audio_framework, so no
 *             cast command leaves the proxy.
 */
static HWTEST(AVCastZoneVolumeProxyTest, SetDegreeToAudio_NoDirectCastSend001, TestSize.Level0)
{
    auto proxy = std::make_shared<AVCastZoneVolumeProxy>();
    auto controller = std::make_shared<MockCastControllerProxy>();
    controller->autoReply_ = false;
    proxy->SetCastController(controller);
    // out-of-range degrees are rejected by audio_framework, never forwarded directly
    proxy->SetDegreeToAudio(-1);
    proxy->SetDegreeToAudio(AVCastZoneVolumeProxy::maxVolumeDegree + 1);
    EXPECT_EQ(controller->receivedCount_, 0);
    // no audio zone registered: the audio call fails, still no direct cast send
    proxy->SetDegreeToAudio(50);
    EXPECT_EQ(controller->receivedCount_, 0);
}

/**
 * @tc.name  : AVCastZoneVolumeProxy_SetDegreeToAudio_RouteThroughAudio001
 * @tc.number: AVCastZoneVolumeProxy_SetDegreeToAudio_RouteThroughAudio001
 * @tc.desc  : The command routing entry only writes the degree into the cast audio zone
 *             (SetVolumeDegree), never sends to cast directly; the SetSystemVolumeDegree
 *             callback audio_framework triggers afterwards forwards the degree and arms
 *             the forward echo count, so the sink echo of the command is skipped without
 *             SaveDegreeToAudio, exactly like a volume key press.
 */
static HWTEST(AVCastZoneVolumeProxyTest, SetDegreeToAudio_RouteThroughAudio001, TestSize.Level0)
{
    auto proxy = std::make_shared<AVCastZoneVolumeProxy>();
    auto controller = std::make_shared<MockCastControllerProxy>();
    controller->autoReply_ = false;
    proxy->SetZoneInfo(1, 100);
    proxy->SetCastController(controller);
    ConsumePushGuard(proxy);
    // routing delegates to audio and sends no cast command itself, whatever audio returns
    proxy->SetDegreeToAudio(50);
    EXPECT_EQ(controller->receivedCount_, 0);
    // audio_framework applied the degree in the zone and called back: forwarded to cast
    proxy->SetSystemVolumeDegree(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, 50);
    EXPECT_EQ(controller->receivedCount_, 1);
    EXPECT_EQ(controller->receivedVolume_, 50);
    // the sink echo of that forward is consumed by the armed echo count, not saved
    AVPlaybackState state;
    BuildVolumeBroadcastState(state, 47, 100);
    proxy->SyncVolumeFromCastState(state);
    EXPECT_EQ(proxy->GetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC), 50);
}

/**
 * @tc.name  : AVCastZoneVolumeProxy_OnVolumeChanged_SameDegreeNoSave001
 * @tc.number: AVCastZoneVolumeProxy_OnVolumeChanged_SameDegreeNoSave001
 * @tc.desc  : Repeated sink broadcasts of the current degree carry no change: after a
 *             source adjustment the first broadcast consumes the echo count, the repeats
 *             of the same degree are not saved back to audio so the source-applied
 *             degree stays, and a real sink change to a different degree still syncs.
 */
static HWTEST(AVCastZoneVolumeProxyTest, OnVolumeChanged_SameDegreeNoSave001, TestSize.Level0)
{
    auto proxy = std::make_shared<AVCastZoneVolumeProxy>();
    auto controller = std::make_shared<MockCastControllerProxy>();
    controller->autoReply_ = false;
    proxy->SetCastController(controller);
    ConsumePushGuard(proxy);
    // the source applies degree 8 and pushes it to the cast device, one echo armed
    proxy->SetSystemVolumeDegree(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, 8);
    EXPECT_EQ(controller->receivedCount_, 1);
    EXPECT_EQ(controller->receivedVolume_, 8);
    // the sink reports the same degree several times: the first consumes the echo
    // count, the repeats carry no change and must not save back to audio
    AVPlaybackState state;
    BuildVolumeBroadcastState(state, 8, 100);
    proxy->SyncVolumeFromCastState(state);
    proxy->SyncVolumeFromCastState(state);
    proxy->SyncVolumeFromCastState(state);
    EXPECT_EQ(proxy->GetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC), 8);
    // a real sink change to a different degree still syncs
    BuildVolumeBroadcastState(state, 30, 100);
    proxy->SyncVolumeFromCastState(state);
    EXPECT_EQ(proxy->GetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC), 30);
}

/**
 * @tc.name  : AVCastZoneVolumeProxy_OnVolumeChanged_BurstKeepsEchoCounts001
 * @tc.number: AVCastZoneVolumeProxy_OnVolumeChanged_BurstKeepsEchoCounts001
 * @tc.desc  : One sink event may broadcast the same volume several times: with two
 *             pushes outstanding, the burst of the first volume consumes only its own
 *             echo count, the repeats consume nothing and leak into no save, and the
 *             echo of the second push is still skipped as an echo; a real sink change
 *             afterwards still syncs.
 */
static HWTEST(AVCastZoneVolumeProxyTest, OnVolumeChanged_BurstKeepsEchoCounts001, TestSize.Level0)
{
    auto proxy = std::make_shared<AVCastZoneVolumeProxy>();
    auto controller = std::make_shared<MockCastControllerProxy>();
    controller->autoReply_ = false;
    proxy->SetCastController(controller);
    ConsumePushGuard(proxy);
    // two pushes outstanding: degrees 6 and 13, two echo counts armed
    proxy->SetSystemVolumeDegree(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, 6);
    proxy->SetSystemVolumeDegree(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, 13);
    EXPECT_EQ(controller->receivedCount_, 2);
    // the first volume bursts several broadcasts of the same degree: only the first
    // consumes one echo count, the repeats must not eat the second push's count nor
    // leak into the sink-sync path
    AVPlaybackState state;
    BuildVolumeBroadcastState(state, 6, 100);
    proxy->SyncVolumeFromCastState(state);
    proxy->SyncVolumeFromCastState(state);
    proxy->SyncVolumeFromCastState(state);
    EXPECT_EQ(proxy->GetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC), 13);
    // the echo of the second push still has its count and is skipped as an echo
    BuildVolumeBroadcastState(state, 13, 100);
    proxy->SyncVolumeFromCastState(state);
    EXPECT_EQ(proxy->GetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC), 13);
    // a real sink change afterwards still syncs
    BuildVolumeBroadcastState(state, 40, 100);
    proxy->SyncVolumeFromCastState(state);
    EXPECT_EQ(proxy->GetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC), 40);
}

/**
 * @tc.name  : AVCastZoneVolumeProxy_SetMute_ForwardToCast001
 * @tc.number: AVCastZoneVolumeProxy_SetMute_ForwardToCast001
 * @tc.desc  : Audio mute and unmute each send one toggle mute command to the cast
 *             device: the mute command reports no callback so no volume sync happens,
 *             and the volume broadcast after unmute carries the current degree and
 *             flows through the normal sink sync path.
 */
static HWTEST(AVCastZoneVolumeProxyTest, SetMute_ForwardToCast001, TestSize.Level0)
{
    auto proxy = std::make_shared<AVCastZoneVolumeProxy>();
    auto controller = std::make_shared<MockCastControllerProxy>();
    controller->autoReply_ = false;
    proxy->SetCastController(controller);
    // mute: one toggle command, cast+ reports no callback so the degree stays unknown
    EXPECT_EQ(proxy->SetMute(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, true),
        AVSESSION_SUCCESS);
    EXPECT_EQ(controller->receivedCount_, 1);
    EXPECT_EQ(controller->receivedCmd_, AVCastControlCommand::CAST_CONTROL_CMD_TOGGLE_MUTE);
    EXPECT_EQ(proxy->GetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC), -1);
    // unmute: another toggle command
    EXPECT_EQ(proxy->SetMute(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, false),
        AVSESSION_SUCCESS);
    EXPECT_EQ(controller->receivedCount_, 2);
    EXPECT_EQ(controller->receivedCmd_, AVCastControlCommand::CAST_CONTROL_CMD_TOGGLE_MUTE);
    // the volume broadcast after unmute carries the current degree and syncs normally
    AVPlaybackState state;
    BuildVolumeBroadcastState(state, 8, 100);
    proxy->SyncVolumeFromCastState(state);
    EXPECT_EQ(proxy->GetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC), 8);
}

/**
 * @tc.name  : AVCastZoneVolumeProxy_SetMute_NonMusicType_NoForward001
 * @tc.number: AVCastZoneVolumeProxy_SetMute_NonMusicType_NoForward001
 * @tc.desc  : Non-media volume types are not forwarded to the cast device: the mute
 *             event is acknowledged without any cast command.
 */
static HWTEST(AVCastZoneVolumeProxyTest, SetMute_NonMusicType_NoForward001, TestSize.Level0)
{
    auto proxy = std::make_shared<AVCastZoneVolumeProxy>();
    auto controller = std::make_shared<MockCastControllerProxy>();
    controller->autoReply_ = false;
    proxy->SetCastController(controller);
    EXPECT_EQ(proxy->SetMute(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_RING, true),
        AVSESSION_SUCCESS);
    EXPECT_EQ(proxy->SetMute(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_VOICE_CALL, true),
        AVSESSION_SUCCESS);
    EXPECT_EQ(controller->receivedCount_, 0);
    EXPECT_EQ(proxy->SetMute(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, true),
        AVSESSION_SUCCESS);
    EXPECT_EQ(controller->receivedCount_, 1);
}

/**
 * @tc.name  : AVCastZoneVolumeProxy_SetSystemVolumeDegree_RemoteClamp001
 * @tc.number: AVCastZoneVolumeProxy_SetSystemVolumeDegree_RemoteClamp001
 * @tc.desc  : When the sink clamps the pushed degree (reply 47 for push 50), the reply is a
 *             forward echo mapped by the cast curve: it is skipped, so the audio baseline
 *             keeps the degree audio_framework already applied. The reply arrives after
 *             the call returns, like the real cast callback.
 */
static HWTEST(AVCastZoneVolumeProxyTest, SetSystemVolumeDegree_RemoteClamp001, TestSize.Level0)
{
    auto proxy = std::make_shared<AVCastZoneVolumeProxy>();
    auto controller = std::make_shared<MockCastControllerProxy>();
    controller->autoReply_ = false;
    proxy->SetCastController(controller);
    ConsumePushGuard(proxy);
    proxy->SetSystemVolumeDegree(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, 50);
    EXPECT_EQ(controller->receivedVolume_, 50);
    AVPlaybackState state;
    BuildVolumeBroadcastState(state, 47, 100);
    proxy->SyncVolumeFromCastState(state);
    EXPECT_EQ(proxy->GetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC), 50);
}

/**
 * @tc.name  : AVCastZoneVolumeProxy_SetSystemVolumeDegree_ForwardEchoKeepAudioLevel001
 * @tc.number: AVCastZoneVolumeProxy_SetSystemVolumeDegree_ForwardEchoKeepAudioLevel001
 * @tc.desc  : The cast curve maps the pushed degree to a different value (audio level 2
 *             degree 11 replied as cast 6): the reply is skipped so the audio baseline
 *             keeps degree 11 and later presses keep stepping up. Replies arrive after
 *             the call returns, like the real cast callback.
 */
static HWTEST(AVCastZoneVolumeProxyTest, SetSystemVolumeDegree_ForwardEchoKeepAudioLevel001, TestSize.Level0)
{
    auto proxy = std::make_shared<AVCastZoneVolumeProxy>();
    auto controller = std::make_shared<MockCastControllerProxy>();
    controller->autoReply_ = false; // the curve reply arrives after the call
    proxy->SetCastController(controller);
    ConsumePushGuard(proxy);
    proxy->SetSystemVolumeDegree(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, 11);
    EXPECT_EQ(controller->receivedVolume_, 11);
    AVPlaybackState state;
    BuildVolumeBroadcastState(state, 6, 100);
    proxy->SyncVolumeFromCastState(state);
    EXPECT_EQ(proxy->GetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC), 11);
    // next press still steps from the audio baseline, not from the cast curve value
    proxy->SetSystemVolumeDegree(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, 21);
    EXPECT_EQ(controller->receivedVolume_, 21);
    BuildVolumeBroadcastState(state, 6, 100);
    proxy->SyncVolumeFromCastState(state);
    EXPECT_EQ(proxy->GetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC), 21);
}

/**
 * @tc.name  : AVCastZoneVolumeProxy_SetSystemVolumeDegree_LongPressLateEchoesSkipped001
 * @tc.number: AVCastZoneVolumeProxy_SetSystemVolumeDegree_LongPressLateEchoesSkipped001
 * @tc.desc  : Rapid key presses with sink echoes arriving only after the last press
 *             (cast reply latency about 1s, press interval far below it): every echo
 *             lands inside the forward echo window and none drags the audio baseline.
 */
static HWTEST(AVCastZoneVolumeProxyTest, SetSystemVolumeDegree_LongPressLateEchoesSkipped001, TestSize.Level0)
{
    auto proxy = std::make_shared<AVCastZoneVolumeProxy>();
    auto controller = std::make_shared<MockCastControllerProxy>();
    controller->autoReply_ = false; // echoes arrive later, not inline
    proxy->SetCastController(controller);
    ConsumePushGuard(proxy);
    // long press: three presses land before any echo returns
    proxy->SetSystemVolumeDegree(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, 11);
    proxy->SetSystemVolumeDegree(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, 21);
    proxy->SetSystemVolumeDegree(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, 31);
    EXPECT_EQ(controller->receivedCount_, 3);
    // the three curve-mapped echoes arrive after the presses, all inside the window
    AVPlaybackState state;
    BuildVolumeBroadcastState(state, 6, 100);
    proxy->SyncVolumeFromCastState(state);
    BuildVolumeBroadcastState(state, 12, 100);
    proxy->SyncVolumeFromCastState(state);
    BuildVolumeBroadcastState(state, 18, 100);
    proxy->SyncVolumeFromCastState(state);
    EXPECT_EQ(proxy->GetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC), 31);
}

/**
 * @tc.name  : AVCastZoneVolumeProxy_OnVolumeChanged_StaleCountSelfHeals001
 * @tc.number: AVCastZoneVolumeProxy_OnVolumeChanged_StaleCountSelfHeals001
 * @tc.desc  : A press the sink never reports back leaves one stale echo count: it
 *             swallows the next broadcast once, then real sink adjustments sync again.
 */
static HWTEST(AVCastZoneVolumeProxyTest, OnVolumeChanged_StaleCountSelfHeals001, TestSize.Level0)
{
    auto proxy = std::make_shared<AVCastZoneVolumeProxy>();
    auto controller = std::make_shared<MockCastControllerProxy>();
    controller->autoReply_ = false;
    proxy->SetCastController(controller);
    ConsumePushGuard(proxy);
    // press 50 arms one echo count the sink never reports
    proxy->SetSystemVolumeDegree(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, 50);
    // the stale count swallows the first broadcast
    AVPlaybackState state;
    BuildVolumeBroadcastState(state, 40, 100);
    proxy->SyncVolumeFromCastState(state);
    EXPECT_EQ(proxy->GetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC), 50);
    // the next real sink adjustment syncs again
    BuildVolumeBroadcastState(state, 30, 100);
    proxy->SyncVolumeFromCastState(state);
    EXPECT_EQ(proxy->GetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC), 30);
}

/**
 * @tc.name  : AVCastZoneVolumeProxy_OnVolumeChanged_CountMatched_ReverseImmediately001
 * @tc.number: AVCastZoneVolumeProxy_OnVolumeChanged_CountMatched_ReverseImmediately001
 * @tc.desc  : A sink adjustment arriving right after the echo (still within the fallback
 *             window) syncs immediately: the echo consumed the only armed count, no time
 *             gate blocks real reverse adjustments.
 */
static HWTEST(AVCastZoneVolumeProxyTest, OnVolumeChanged_CountMatched_ReverseImmediately001, TestSize.Level0)
{
    auto proxy = std::make_shared<AVCastZoneVolumeProxy>();
    auto controller = std::make_shared<MockCastControllerProxy>();
    controller->autoReply_ = false;
    proxy->SetCastController(controller);
    ConsumePushGuard(proxy);
    // press 50 arms exactly one echo count
    proxy->SetSystemVolumeDegree(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, 50);
    // the curve-mapped echo arrives and consumes the only count
    AVPlaybackState state;
    BuildVolumeBroadcastState(state, 6, 100);
    proxy->SyncVolumeFromCastState(state);
    EXPECT_EQ(proxy->GetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC), 50);
    // a real sink adjustment arrives right after, still inside the fallback window
    BuildVolumeBroadcastState(state, 80, 100);
    proxy->SyncVolumeFromCastState(state);
    EXPECT_EQ(proxy->GetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC), 80);
}

/**
 * @tc.name  : AVCastZoneVolumeProxy_SetSystemVolumeDegree_NoWaitBetweenPresses001
 * @tc.number: AVCastZoneVolumeProxy_SetSystemVolumeDegree_NoWaitBetweenPresses001
 * @tc.desc  : Key presses are never blocked or merged by the cast sink callback state:
 *             each press is forwarded immediately, even while the sink has not replied to
 *             the previous push.
 */
static HWTEST(AVCastZoneVolumeProxyTest, SetSystemVolumeDegree_NoWaitBetweenPresses001, TestSize.Level0)
{
    auto proxy = std::make_shared<AVCastZoneVolumeProxy>();
    auto controller = std::make_shared<MockCastControllerProxy>();
    controller->autoReply_ = false;
    proxy->SetCastController(controller);
    ConsumePushGuard(proxy);
    // first press, sink has not replied yet
    proxy->SetSystemVolumeDegree(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, 50);
    EXPECT_EQ(controller->receivedCount_, 1);
    // second press before any sink reply: still forwarded immediately, no deferring
    proxy->SetSystemVolumeDegree(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, 60);
    EXPECT_EQ(controller->receivedCount_, 2);
    EXPECT_EQ(controller->receivedVolume_, 60);
}

/**
 * @tc.name  : AVCastZoneVolumeProxy_SetSystemVolumeDegree_MultiPressConverge001
 * @tc.number: AVCastZoneVolumeProxy_SetSystemVolumeDegree_MultiPressConverge001
 * @tc.desc  : Two consecutive key presses are each forwarded; the last known degree tracks
 *             the last pressed key because sink replies are forward echoes and are skipped.
 */
static HWTEST(AVCastZoneVolumeProxyTest, SetSystemVolumeDegree_MultiPressConverge001, TestSize.Level0)
{
    auto proxy = std::make_shared<AVCastZoneVolumeProxy>();
    auto controller = std::make_shared<MockCastControllerProxy>();
    proxy->SetCastController(controller);
    ConsumePushGuard(proxy);
    proxy->SetSystemVolumeDegree(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, 50);
    proxy->SetSystemVolumeDegree(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, 60);
    EXPECT_EQ(controller->receivedCount_, 2);
    EXPECT_EQ(controller->receivedVolume_, 60);
    EXPECT_EQ(proxy->GetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC), 60);
}

/**
 * @tc.name  : AVCastZoneVolumeProxy_CastVolumeListener_SyncOnStateChange001
 * @tc.number: AVCastZoneVolumeProxy_CastVolumeListener_SyncOnStateChange001
 * @tc.desc  : SetCastController registers the sync listener; sink-side volume broadcast
 *             becomes the last known degree without conversion.
 */
static HWTEST(AVCastZoneVolumeProxyTest, CastVolumeListener_SyncOnStateChange001, TestSize.Level0)
{
    auto proxy = std::make_shared<AVCastZoneVolumeProxy>();
    auto controller = std::make_shared<MockCastControllerProxy>();
    proxy->SetCastController(controller);
    EXPECT_EQ(controller->registerCount_, 1);
    ASSERT_NE(controller->registeredListener_, nullptr);
    AVPlaybackState state;
    BuildVolumeBroadcastState(state, 60, 100);
    controller->registeredListener_->OnCastPlaybackStateChange(state);
    EXPECT_EQ(proxy->GetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC), 60);
}

/**
 * @tc.name  : AVCastZoneVolumeProxy_CastVolumeListener_MaxVolumeIgnored001
 * @tc.number: AVCastZoneVolumeProxy_CastVolumeListener_MaxVolumeIgnored001
 * @tc.desc  : The remote max grid count no longer participates in any conversion: a 20-grid
 *             device reporting cast 10 applies degree 10 as-is.
 */
static HWTEST(AVCastZoneVolumeProxyTest, CastVolumeListener_MaxVolumeIgnored001, TestSize.Level0)
{
    auto proxy = std::make_shared<AVCastZoneVolumeProxy>();
    auto controller = std::make_shared<MockCastControllerProxy>();
    proxy->SetCastController(controller);
    ASSERT_NE(controller->registeredListener_, nullptr);
    AVPlaybackState state;
    BuildVolumeBroadcastState(state, 10, 20);
    controller->registeredListener_->OnCastPlaybackStateChange(state);
    EXPECT_EQ(proxy->GetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC), 10);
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
 * @tc.desc  : Registration-time initial sync applies the cast playback volume as the last
 *             known degree, and the one-shot guard drops the following registration push
 *             (even of the same value); a real key press afterwards passes through.
 */
static HWTEST(AVCastZoneVolumeProxyTest, InitialStateSync001, TestSize.Level0)
{
    auto proxy = std::make_shared<AVCastZoneVolumeProxy>();
    auto controller = std::make_shared<MockCastControllerProxy>();
    proxy->SetCastController(controller);
    AVPlaybackState state;
    BuildVolumeBroadcastState(state, 60, 100);
    proxy->SyncVolumeFromCastState(state);
    EXPECT_EQ(proxy->GetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC), 60);
    // registration push (even same value) is dropped by the one-shot guard, not forwarded
    proxy->SetSystemVolumeDegree(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, 60);
    EXPECT_EQ(controller->receivedCount_, 0);
    // real key press passes through with the degree value as-is
    proxy->SetSystemVolumeDegree(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, 70);
    EXPECT_EQ(controller->receivedCount_, 1);
    EXPECT_EQ(controller->receivedVolume_, 70);
}

/**
 * @tc.name  : AVCastZoneVolumeProxy_InitialAudioPushGuard_DropZoneDefaultPush001
 * @tc.number: AVCastZoneVolumeProxy_InitialAudioPushGuard_DropZoneDefaultPush001
 * @tc.desc  : audio_framework pushes its zone default volume once right after the proxy is
 *             registered; the first MUSIC callback of this push is dropped, and later user
 *             key callbacks pass through as-is.
 */
static HWTEST(AVCastZoneVolumeProxyTest, InitialAudioPushGuard_DropZoneDefaultPush001, TestSize.Level0)
{
    auto proxy = std::make_shared<AVCastZoneVolumeProxy>();
    auto controller = std::make_shared<MockCastControllerProxy>();
    proxy->SetCastController(controller);
    proxy->SetZoneInfo(1, 100);
    AVPlaybackState state;
    BuildVolumeBroadcastState(state, 60, 100);
    proxy->SyncVolumeFromCastState(state);
    // zone default push (3 != 60) is dropped, cast volume untouched
    proxy->SetSystemVolumeDegree(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, 3);
    EXPECT_EQ(controller->receivedCount_, 0);
    // user key press (10 != 60) passes through with the degree value as-is
    proxy->SetSystemVolumeDegree(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, 10);
    EXPECT_EQ(controller->receivedCount_, 1);
    EXPECT_EQ(controller->receivedVolume_, 10);
}

/**
 * @tc.name  : AVCastZoneVolumeProxy_UnbindCastController_UnregisterListener001
 * @tc.number: AVCastZoneVolumeProxy_UnbindCastController_UnregisterListener001
 * @tc.desc  : UnbindCastController unregisters the listener from the cast controller, is
 *             safe to call repeatedly, and the forward path no longer reaches the device.
 */
static HWTEST(AVCastZoneVolumeProxyTest, UnbindCastController_UnregisterListener001, TestSize.Level0)
{
    auto proxy = std::make_shared<AVCastZoneVolumeProxy>();
    auto controller = std::make_shared<MockCastControllerProxy>();
    controller->autoReply_ = false;
    proxy->SetCastController(controller);
    EXPECT_EQ(controller->registerCount_, 1);
    ASSERT_NE(controller->registeredListener_, nullptr);
    proxy->UnbindCastController();
    EXPECT_EQ(controller->unregisterCount_, 1);
    EXPECT_EQ(controller->registeredListener_, nullptr);
    proxy->UnbindCastController(); // repeated unbind is safe, no extra unregister call
    EXPECT_EQ(controller->unregisterCount_, 1);
    // forward path after unbind does not reach the cast device
    proxy->SetSystemVolumeDegree(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, 50);
    EXPECT_EQ(controller->receivedCount_, 0);
}

/**
 * @tc.name  : AVCastZoneVolumeProxy_SetCastController_RetryAfterRegisterFail001
 * @tc.number: AVCastZoneVolumeProxy_SetCastController_RetryAfterRegisterFail001
 * @tc.desc  : A failed listener registration keeps the proxy unbound, rebinding the same
 *             controller retries the registration instead of skipping it.
 */
static HWTEST(AVCastZoneVolumeProxyTest, SetCastController_RetryAfterRegisterFail001, TestSize.Level0)
{
    auto proxy = std::make_shared<AVCastZoneVolumeProxy>();
    auto controller = std::make_shared<MockCastControllerProxy>();
    controller->registerResult_ = AVSESSION_ERROR; // simulate IPC failure on first bind
    proxy->SetCastController(controller);
    ConsumePushGuard(proxy);
    // failed bind leaves the proxy unbound, key presses are not forwarded to cast
    proxy->SetSystemVolumeDegree(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, 50);
    EXPECT_EQ(controller->receivedCount_, 0);
    EXPECT_EQ(controller->registerCount_, 0);
    // rebinding the same controller is not skipped, the retry succeeds
    controller->registerResult_ = AVSESSION_SUCCESS;
    proxy->SetCastController(controller);
    EXPECT_EQ(controller->registerCount_, 1);
    proxy->SetSystemVolumeDegree(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC, 60);
    EXPECT_EQ(controller->receivedCount_, 1);
    EXPECT_EQ(controller->receivedVolume_, 60);
    // sink reply after the retry reaches the proxy again
    EXPECT_EQ(proxy->GetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC), 60);
}

/**
 * @tc.name  : AVCastZoneVolumeProxy_GetMaxCastVolume001
 * @tc.number: AVCastZoneVolumeProxy_GetMaxCastVolume001
 * @tc.desc  : GetMaxCastVolume returns true with the parsed value for a volume broadcast state.
 */
static HWTEST(AVCastZoneVolumeProxyTest, GetMaxCastVolume001, TestSize.Level0)
{
    AVPlaybackState state;
    BuildVolumeBroadcastState(state, 30, 100);
    EXPECT_TRUE(AVCastZoneVolumeProxy::HasMaxCastVolume(state));
    int32_t maxCastVolume = AVCastZoneVolumeProxy::defaultMaxCastVolume;
    EXPECT_TRUE(AVCastZoneVolumeProxy::GetMaxCastVolume(state, maxCastVolume));
    EXPECT_EQ(maxCastVolume, 100);
}

/**
 * @tc.name  : AVCastZoneVolumeProxy_GetMaxCastVolume002
 * @tc.number: AVCastZoneVolumeProxy_GetMaxCastVolume002
 * @tc.desc  : GetMaxCastVolume returns false when extras are absent, even with volume set.
 */
static HWTEST(AVCastZoneVolumeProxyTest, GetMaxCastVolume002, TestSize.Level0)
{
    AVPlaybackState state;
    EXPECT_FALSE(AVCastZoneVolumeProxy::HasMaxCastVolume(state));
    int32_t maxCastVolume = AVCastZoneVolumeProxy::defaultMaxCastVolume;
    EXPECT_FALSE(AVCastZoneVolumeProxy::GetMaxCastVolume(state, maxCastVolume));
    EXPECT_EQ(maxCastVolume, AVCastZoneVolumeProxy::defaultMaxCastVolume); // default survives when extras are absent
    state.SetVolume(30); // volume without maxCastVolume extras is not a volume broadcast
    EXPECT_FALSE(AVCastZoneVolumeProxy::HasMaxCastVolume(state));
    EXPECT_FALSE(AVCastZoneVolumeProxy::GetMaxCastVolume(state, maxCastVolume));
    EXPECT_EQ(maxCastVolume, AVCastZoneVolumeProxy::defaultMaxCastVolume);
}

/**
 * @tc.name  : AVCastZoneVolumeProxy_GetMaxCastVolume003
 * @tc.number: AVCastZoneVolumeProxy_GetMaxCastVolume003
 * @tc.desc  : GetMaxCastVolume rejects out-of-range values while HasMaxCastVolume only checks the key.
 */
static HWTEST(AVCastZoneVolumeProxyTest, GetMaxCastVolume003, TestSize.Level0)
{
    AVPlaybackState state;
    BuildVolumeBroadcastState(state, 30, AVCastZoneVolumeProxy::maxVolumeDegree + 1);
    EXPECT_TRUE(AVCastZoneVolumeProxy::HasMaxCastVolume(state));
    int32_t maxCastVolume = AVCastZoneVolumeProxy::defaultMaxCastVolume;
    EXPECT_FALSE(AVCastZoneVolumeProxy::GetMaxCastVolume(state, maxCastVolume));
    EXPECT_EQ(maxCastVolume, AVCastZoneVolumeProxy::defaultMaxCastVolume); // out-of-range value never leaks
}

/**
 * @tc.name  : AVCastZoneVolumeProxy_SyncStreamStatus_PlayPauseCallback001
 * @tc.number: AVCastZoneVolumeProxy_SyncStreamStatus_PlayPauseCallback001
 * @tc.desc  : Play/pause state broadcasts (no maxCastVolume extras) with a registered zone reach
 *             the play state sync without touching the volume path: no cast command is sent and
 *             the last known degree stays untouched.
 */
static HWTEST(AVCastZoneVolumeProxyTest, SyncStreamStatus_PlayPauseCallback001, TestSize.Level0)
{
    auto proxy = std::make_shared<AVCastZoneVolumeProxy>();
    auto controller = std::make_shared<MockCastControllerProxy>();
    controller->autoReply_ = false;
    proxy->SetZoneInfo(1, 100);
    proxy->SetCastController(controller);
    ASSERT_NE(controller->registeredListener_, nullptr);
    AVPlaybackState state;
    state.SetState(AVPlaybackState::PLAYBACK_STATE_PLAY);
    controller->registeredListener_->OnCastPlaybackStateChange(state);
    state.SetState(AVPlaybackState::PLAYBACK_STATE_PAUSE);
    controller->registeredListener_->OnCastPlaybackStateChange(state);
    EXPECT_EQ(controller->receivedCount_, 0);
    EXPECT_EQ(proxy->GetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC), -1);
}

/**
 * @tc.name  : AVCastZoneVolumeProxy_SyncStreamStatus_NoZone_Skip001
 * @tc.number: AVCastZoneVolumeProxy_SyncStreamStatus_NoZone_Skip001
 * @tc.desc  : State broadcasts before the cast audio zone is registered are skipped without
 *             side effects on the volume path.
 */
static HWTEST(AVCastZoneVolumeProxyTest, SyncStreamStatus_NoZone_Skip001, TestSize.Level0)
{
    auto proxy = std::make_shared<AVCastZoneVolumeProxy>();
    auto controller = std::make_shared<MockCastControllerProxy>();
    controller->autoReply_ = false;
    proxy->SetCastController(controller);
    ASSERT_NE(controller->registeredListener_, nullptr);
    AVPlaybackState state;
    state.SetState(AVPlaybackState::PLAYBACK_STATE_PLAY);
    controller->registeredListener_->OnCastPlaybackStateChange(state);
    EXPECT_EQ(controller->receivedCount_, 0);
    EXPECT_EQ(proxy->GetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC), -1);
}
/**
 * @tc.name  : AVCastZoneVolumeProxy_SyncStreamStatus_ProgressBroadcast_Filtered001
 * @tc.number: AVCastZoneVolumeProxy_SyncStreamStatus_ProgressBroadcast_Filtered001
 * @tc.desc  : Per-second progress broadcasts (state stays the default INITIAL with duration
 *             extras) are filtered by the play/pause gate: no cast command, no volume
 *             pollution, no stream status report.
 */
static HWTEST(AVCastZoneVolumeProxyTest, SyncStreamStatus_ProgressBroadcast_Filtered001, TestSize.Level0)
{
    auto proxy = std::make_shared<AVCastZoneVolumeProxy>();
    auto controller = std::make_shared<MockCastControllerProxy>();
    controller->autoReply_ = false;
    proxy->SetZoneInfo(1, 100);
    proxy->SetCastController(controller);
    ASSERT_NE(controller->registeredListener_, nullptr);
    AVPlaybackState state; // per-second progress broadcast: state stays INITIAL, duration only
    state.SetDuration(100);
    controller->registeredListener_->OnCastPlaybackStateChange(state);
    controller->registeredListener_->OnCastPlaybackStateChange(state);
    EXPECT_EQ(controller->receivedCount_, 0);
    EXPECT_EQ(proxy->GetSystemVolume(AudioStandard::DEVICE_TYPE_SPEAKER, AudioStandard::STREAM_MUSIC), -1);
}
} // namespace AVSession
} // namespace OHOS
