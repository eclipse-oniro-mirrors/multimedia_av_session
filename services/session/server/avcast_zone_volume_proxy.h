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

#include "audio_zone_types.h"
#include "avcast_control_command.h"
#include "i_avcast_controller_proxy.h"

namespace OHOS::AVSession {
class AVCastZoneVolumeProxy;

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
 * @brief volume proxy bound to a cast session: forwards volume key events to the cast
 * device and skips reverse-sync loop-back callbacks via lastSyncedVolume_.
 */
class AVCastZoneVolumeProxy : public AudioStandard::AudioZoneVolumeProxy,
    public std::enable_shared_from_this<AVCastZoneVolumeProxy> {
public:
    AVCastZoneVolumeProxy() = default;

    ~AVCastZoneVolumeProxy() override = default;

    /**
     * @brief volume key entry from audio_framework, only STREAM_MUSIC is forwarded.
     * @param { DeviceType } deviceType - The device type of the volume event.
     * @param { AudioVolumeType } volumeType - The volume type, non-media types are ignored.
     * @param { int32_t } volumeLevel - The volume level set by the volume key.
     */
    void SetSystemVolume(const AudioStandard::DeviceType deviceType,
        const AudioStandard::AudioVolumeType volumeType, const int32_t volumeLevel) override;

    /**
     * @brief returns the last synced volume level.
     * @param { DeviceType } deviceType - The device type of the volume query.
     * @param { AudioVolumeType } volumeType - The volume type of the volume query.
     * @return { int32_t } The last synced volume level.
     */
    int32_t GetSystemVolume(const AudioStandard::DeviceType deviceType,
        const AudioStandard::AudioVolumeType volumeType) override;

    /**
     * @brief reverse sync entry from cast sink volume change.
     * @param { int } volume - The cast volume reported by the sink side.
     * @param { int } maxVolume - The max cast volume reported by the sink side.
     */
    void OnVolumeChanged(int volume, int maxVolume);

    /**
     * @brief syncs volume from a cast playback state, shared by the sink listener callback
     * and the registration-time initial sync.
     * @param { AVPlaybackState } state - The cast playback state containing volume.
     */
    void SyncVolumeFromCastState(const AVPlaybackState& state);

    /**
     * @brief binds the cast controller for volume forwarding and sink reverse sync.
     * @param { shared_ptr<IAVCastControllerProxy> } castController - The cast controller to bind.
     */
    void SetCastController(std::shared_ptr<IAVCastControllerProxy> castController);

    /**
     * @brief unregisters the volume sync listener, safe to call repeatedly.
     */
    void UnbindCastController();

    /**
     * @brief sets volume range for level conversion.
     * @param { int32_t } maxVolumeLevel local volume level range (audio_framework side).
     * @param { int32_t } maxCastVolume cast device volume range.
     */
    void SetVolumeRange(int32_t maxVolumeLevel, int32_t maxCastVolume);

    /**
     * @brief sets zone id and uid used to sync volume back to audio_framework.
     * @param { int32_t } zoneId - The audio zone id of this cast session.
     * @param { int32_t } uid - The uid of the casting application.
     */
    void SetZoneInfo(int32_t zoneId, int32_t uid);

private:
    int32_t ConvertToCastVolume(int32_t volumeLevel) const;
    int32_t ConvertToLevel(int32_t castVolume, int32_t maxCastVolume) const;
    void SendVolumeToCast(int32_t volumeLevel);

    std::atomic<int32_t> lastSyncedVolume_ { -1 };
    std::atomic<bool> initialAudioPushGuardActive_ { true };
    std::shared_ptr<IAVCastControllerProxy> castController_;
    std::shared_ptr<CastVolumeSyncListener> castVolumeListener_;
    int32_t maxVolumeLevel_ = 15;
    int32_t maxCastVolume_ = 15;
    int32_t zoneId_ = AudioStandard::INVALID_ZONEID;
    int32_t uid_ = 0;
};
} // namespace OHOS::AVSession
#endif // OHOS_AVCAST_ZONE_VOLUME_PROXY_H
