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

#ifndef OHOS_AVCAST_ZONE_VOLUME_PROXY_H
#define OHOS_AVCAST_ZONE_VOLUME_PROXY_H

#include <atomic>
#include <memory>
#include <mutex>

#include "audio_zone_types.h"
#include "avcast_control_command.h"
#include "i_avcast_controller_proxy.h"

#ifdef CASTPLUS_CAST_ENGINE_ENABLE
namespace OHOS::AVSession {
class AVCastZoneVolumeProxy;

/**
 * @brief zone info collected while binding a cast volume zone; consumed by
 *        AVCastZoneVolumeProxy to commit zone and device data during Bind.
 */
struct CastVolumeZoneInfo {
    int32_t zoneId = 0;
    std::string networkId;
    bool hasInitialCastState = false;
    AVPlaybackState castPlaybackState;
    std::shared_ptr<AudioStandard::AudioDeviceDescriptor> castDeviceDescriptor;
};

/**
 * @brief forwards cast volume changes to AVCastZoneVolumeProxy for reverse sync.
 */
class CastVolumeSyncListener : public IAVCastControllerProxyListener {
public:
    explicit CastVolumeSyncListener(std::weak_ptr<AVCastZoneVolumeProxy> proxy) : proxy_(std::move(proxy)) {}

    ~CastVolumeSyncListener() override = default;

    void OnCastPlaybackStateChange(const AVPlaybackState& state) override;

    void OnMediaItemChange(const AVQueueItem& avQueueItem) override {}

    void OnPlayNext() override {}

    void OnPlayPrevious() override {}

    void OnSeekDone(const int32_t seekNumber) override {}

    void OnVideoSizeChange(const int32_t width, const int32_t height) override {}

    void OnPlayerError(const int32_t errorCode, const std::string& errorMsg) override {}

    void OnEndOfStream(const int32_t isLooping) override {}

    void OnPlayRequest(const AVQueueItem& avQueueItem) override {}

    void OnKeyRequest(const std::string& assetId, const std::vector<uint8_t>& keyRequestData) override {}

    void OnValidCommandChange(const std::vector<int32_t>& cmds) override {}

    int32_t OnCustomData(const AAFwk::WantParams& data) override { return 0; }

    int32_t onDataSrcRead(const std::shared_ptr<AVSharedMemoryBase>& mem, uint32_t length,
        int64_t pos, int32_t& result) override { return 0; }

private:
    std::weak_ptr<AVCastZoneVolumeProxy> proxy_;
};

/**
 * @brief volume proxy bound to a cast session: passes 0~100 degree volume between
 *        audio_framework and the cast device without conversion. Key-triggered
 *        degrees are only forwarded to the cast device because audio_framework
 *        has already applied the key itself; app command degrees are routed through
 *        SetDegreeToAudio, which writes the degree into the audio zone
 *        first and lets the SetSystemVolumeDegree callback do the cast forwarding,
 *        so every degree change reaches the cast device through the same path;
 *        the cast broadcast echoed back from a push is matched by an echo count
 *        (each push arms one and opens a new broadcast event, each new broadcast
 *        value consumes one, repeats of the same value consume none) and skipped;
 *        sink-reported degrees are saved back through the silent SaveVolumeDegree
 *        so later keys step from the applied value; audio mute changes toggle the
 *        cast mute state once per change, cast+ reports no mute callback and the
 *        volume broadcast after unmute flows through the sink sync path.
 */
class AVCastZoneVolumeProxy : public AudioStandard::AudioZoneVolumeProxy,
    public std::enable_shared_from_this<AVCastZoneVolumeProxy> {
public:
    /**
     * @brief degree volume upper base, both audio degree and cast volume use 0~100.
     */
    static constexpr int32_t maxVolumeDegree = 100;

    /**
     * @brief fallback max cast volume when the remote value is unavailable.
     */
    static constexpr int32_t defaultMaxCastVolume = 15;

    AVCastZoneVolumeProxy() = default;

    /**
     * @brief level-based volume entry, kept empty because the degree model only
     *        consumes SetSystemVolumeDegree events.
     * @param { DeviceType } deviceType - The device type of the volume event.
     * @param { AudioVolumeType } volumeType - The volume type of the volume event.
     * @param { int32_t } volumeLevel - The level volume, ignored in the degree model.
     */
    void SetSystemVolume(const AudioStandard::DeviceType deviceType,
        const AudioStandard::AudioVolumeType volumeType, const int32_t volumeLevel) override {}

    /**
     * @brief volume key entry from audio_framework, degree volume in 0~100 range.
     * @param { DeviceType } deviceType - The device type of the volume event.
     * @param { AudioVolumeType } volumeType - The volume type, non-media types are ignored.
     * @param { int32_t } volumeDegree - The degree volume (0~100) applied by the volume key.
     */
    void SetSystemVolumeDegree(const AudioStandard::DeviceType deviceType,
        const AudioStandard::AudioVolumeType volumeType, const int32_t volumeDegree) override;
    /**
     * @brief returns the last known degree volume seen from audio or the cast device.
     * @param { DeviceType } deviceType - The device type of the volume query.
     * @param { AudioVolumeType } volumeType - The volume type of the volume query.
     * @return { int32_t } The last known degree volume, -1 when unknown.
     */
    int32_t GetSystemVolume(const AudioStandard::DeviceType deviceType,
        const AudioStandard::AudioVolumeType volumeType) override;

    /**
     * @brief mute entry from audio_framework: toggles the cast mute state once per
     *        audio mute change, so the flip always lands on the state audio asks for;
     *        cast+ reports no mute callback, the volume broadcast after unmute flows
     *        through the normal sink sync path.
     * @param { DeviceType } deviceType - The device type of the mute event.
     * @param { AudioVolumeType } volumeType - The volume type, non-media types are ignored.
     * @param { bool } mute - The mute state audio_framework applied.
     * @return { int32_t } SUCCESS when the proxy handled the mute event.
     */
    int32_t SetMute(const AudioStandard::DeviceType deviceType,
        const AudioStandard::AudioVolumeType volumeType, const bool mute) override;

    /**
     * @brief reverse sync entry from cast sink volume change, degree passed through;
     *        repeats of one sink broadcast consume no echo count and carry no state
     *        change.
     * @param { int } volume - The cast volume (0~100) reported by the sink side.
     */
    void OnVolumeChanged(int volume);

    /**
     * @brief syncs volume from a cast playback state, shared by the sink listener callback
     *        and the registration-time initial sync.
     * @param { AVPlaybackState } state - The cast playback state containing volume.
     */
    void SyncVolumeFromCastState(const AVPlaybackState& state);

    /**
     * @brief checks whether the playback state carries the maxCastVolume key,
     *        which marks real volume change broadcasts from the cast sink.
     * @param { AVPlaybackState } state - The cast playback state.
     * @return { bool } true when the state is a volume change broadcast.
     */
    static bool HasMaxCastVolume(const AVPlaybackState& state);

    /**
     * @brief parses the max cast volume from playback state extras for the
     *        registration path, the key is filled by HwCastStreamPlayer.
     * @param { AVPlaybackState } state - The cast playback state.
     * @param { int32_t& } maxCastVolume - The remote device max volume.
     * @return { bool } true when the key exists and the value is in range.
     */
    static bool GetMaxCastVolume(const AVPlaybackState& state, int32_t& maxCastVolume);

    /**
     * @brief binds the cast controller for volume forwarding and sink reverse sync,
     *        a failed registration keeps the proxy unbound so the same controller retries.
     * @param { shared_ptr<IAVCastControllerProxy> } castController - The cast controller to bind.
     */
    void SetCastController(std::shared_ptr<IAVCastControllerProxy> castController);

    /**
     * @brief unregisters the volume sync listener, safe to call repeatedly.
     */
    void UnbindCastController();

    /**
     * @brief binds the audio volume zone for a cast session: creates the zone and the cast
     *        virtual device, applies the zone config and uid membership, registers this
     *        proxy to audio_framework, then syncs the initial cast volume and stream status;
     *        a failed step rolls back the audio zone, and the caller should discard this
     *        proxy and create a new one for a retry.
     * @param { int64_t } castHandle - The cast handle of the casting session.
     * @param { DeviceInfo& } deviceInfo - The cast output device info.
     * @param { shared_ptr<IAVCastControllerProxy> } castController - The cast controller proxy.
     * @param { int32_t } uid - The uid of the casting application.
     * @param { int32_t } pid - The pid of the casting application.
     * @return { int32_t } AVSESSION_SUCCESS when the proxy is bound, error otherwise.
     */
    int32_t Bind(int64_t castHandle, const DeviceInfo& deviceInfo,
        std::shared_ptr<IAVCastControllerProxy> castController, int32_t uid, int32_t pid);

    /**
     * @brief unregisters this proxy from audio_framework and releases the audio zone.
     *        Zone members stay unchanged after unbind so asynchronous callback reads
     *        stay race-free; the caller drops this proxy right after Unbind, a stale
     *        instance is never reused.
     */
    void Unbind();

    /**
     * @brief moves the volume key adjust zone between the cast zone and the local zone
     *        when the casting application switches foreground/background.
     * @param { bool } isForeground - The foreground state of the casting application.
     */
    void UpdateAdjustVolumeZone(bool isForeground);

    /**
     * @brief sets zone id and uid used to sync volume back to audio_framework.
     * @param { int32_t } zoneId - The audio zone id of this cast session.
     * @param { int32_t } uid - The uid of the casting application.
     */
    void SetZoneInfo(int32_t zoneId, int32_t uid);

    /**
     * @brief keeps the cast virtual device used to unbind the device from the audio zone,
     *        set before the cast controller is bound so Unbind never sees a missing device.
     * @param { shared_ptr<AudioDeviceDescriptor> } deviceDesc - The cast virtual device descriptor.
     */
    void SetCastDeviceDescriptor(std::shared_ptr<AudioStandard::AudioDeviceDescriptor> deviceDesc);

    /**
     * @brief reports the cast playing status to audio_framework through SetAudioZonePlayState with
     *        the registered zone id, shared by the sink listener callback and the registration-time
     *        initial sync; only real play/pause broadcasts drive the sync, per-second progress
     *        broadcasts carry the default INITIAL state and are filtered; broadcasts before the
     *        zone is registered are skipped.
     * @param { AVPlaybackState } state - The cast playback state.
     */
    void SyncStreamStatusFromCastState(const AVPlaybackState& state);

    /**
     * @brief routes the app command degree into the cast audio zone through the loud
     *        SetVolumeDegree, which triggers the SetSystemVolumeDegree callback to
     *        forward the degree to the cast device, so the command never sends to
     *        cast directly.
     * @param { int32_t } volumeDegree - The degree volume (0~100) commanded by the app.
     */
    void SetDegreeToAudio(int32_t volumeDegree);

private:
    /**
     * @brief collects the zone data for Bind: queries the cast network id and remote device
     *        type, creates the audio zone, reads the initial cast state, and applies the
     *        audio zone config; a failed step rolls back the created zone.
     */
    int32_t BindAudioZone(int64_t castHandle, const DeviceInfo& deviceInfo,
        std::shared_ptr<IAVCastControllerProxy> castController, int32_t uid,
        CastVolumeZoneInfo& zoneInfo);

    /**
     * @brief saves the sink-reported degree to the cast audio zone through the
     *        silent SaveVolumeDegree, which does not trigger the callback.
     */
    void SaveDegreeToAudio(int32_t volumeDegree);

    /**
     * @brief sends degree to the cast device without conversion.
     */
    void SendDegreeToCast(int32_t volumeDegree);

    /**
     * @brief sends the toggle mute command to the cast device.
     */
    void SendMuteToCast();

    std::atomic<int32_t> lastKnownDegree_ { -1 };
    std::atomic<bool> initialAudioPushGuardActive_ { true };
    std::atomic<int32_t> forwardEchoPendingCount_ { 0 };
    // the last degree seen from a sink broadcast: repeats of it belong to the same
    // sink event and consume no echo count; each push resets it to open a new event
    std::atomic<int32_t> lastBroadcastDegree_ { -1 };
    std::mutex castControllerMutex_;
    std::shared_ptr<IAVCastControllerProxy> castController_;
    std::shared_ptr<CastVolumeSyncListener> castVolumeListener_;
    std::shared_ptr<AudioStandard::AudioDeviceDescriptor> castDeviceDescriptor_;
    std::string networkId_;
    std::atomic<int32_t> zoneId_ = AudioStandard::INVALID_ZONEID;
    std::atomic<int32_t> uid_ { 0 };
    static constexpr const char *castVolumeZoneName = "AVCastVolumeZone";
};
} // namespace OHOS::AVSession
#endif

#endif // OHOS_AVCAST_ZONE_VOLUME_PROXY_H
