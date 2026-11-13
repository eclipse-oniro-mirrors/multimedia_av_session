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

#include "avcast_zone_volume_proxy.h"

#include "audio_adapter.h"
#include "avsession_errors.h"
#include "avsession_log.h"
#include "int_wrapper.h"
#include "want_params.h"

namespace OHOS::AVSession {
namespace {
constexpr const char* MAX_CAST_VOLUME_KEY = "maxCastVolume";
}

void CastVolumeSyncListener::OnCastPlaybackStateChange(const AVPlaybackState& state)
{
    auto proxy = proxy_.lock();
    CHECK_AND_RETURN_LOG(proxy != nullptr, "volume proxy expired, skip sink volume sync");
    proxy->SyncVolumeFromCastState(state);
}

void AVCastZoneVolumeProxy::SetCastController(std::shared_ptr<IAVCastControllerProxy> castController)
{
    SLOGI("SetCastController");
    if (castController_ == castController) {
        SLOGI("same cast controller, skip rebind");
        return;
    }
    UnbindCastController();
    castController_ = castController;
    CHECK_AND_RETURN_LOG(castController_ != nullptr, "castController is nullptr, sink volume sync inactive");
    castVolumeListener_ = std::make_shared<CastVolumeSyncListener>(weak_from_this());
    auto ret = castController_->RegisterControllerListener(castVolumeListener_);
    if (ret != AVSESSION_SUCCESS) {
        SLOGE("RegisterControllerListener failed ret=%{public}d", ret);
        castVolumeListener_ = nullptr;
    }
}

void AVCastZoneVolumeProxy::SyncVolumeFromCastState(const AVPlaybackState& state)
{
    auto extras = state.GetExtras();
    CHECK_AND_RETURN_LOG(extras != nullptr, "no extras, not a volume change broadcast");
    auto value = extras->GetParam(MAX_CAST_VOLUME_KEY);
    CHECK_AND_RETURN_LOG(value != nullptr, "maxCastVolume not in extras");
    auto* intValue = AAFwk::IInteger::Query(value);
    CHECK_AND_RETURN_LOG(intValue != nullptr, "maxCastVolume is not integer type");
    int32_t maxCastVolume = AAFwk::Integer::Unbox(intValue);
    CHECK_AND_RETURN_LOG(maxCastVolume > 0, "maxCastVolume is invalid");
    int32_t volume = state.GetVolume();
    CHECK_AND_RETURN_LOG(volume >= 0, "volume is invalid");
    OnVolumeChanged(volume, maxCastVolume);
}

void AVCastZoneVolumeProxy::OnVolumeChanged(int volume, int maxVolume)
{
    SLOGI("OnVolumeChanged volume=%{public}d maxVolume=%{public}d", volume, maxVolume);
    CHECK_AND_RETURN_LOG(maxVolume > 0, "maxVolume is invalid");
    CHECK_AND_RETURN_LOG(maxVolumeLevel_ > 0, "maxVolumeLevel_ is invalid");
    maxCastVolume_ = maxVolume;
    int32_t volumeLevel = ConvertToLevel(volume, maxVolume);
    lastSyncedVolume_.store(volumeLevel);
    auto ret = AudioAdapter::GetInstance().SetVolumeForZone(volumeLevel, uid_, zoneId_);
    if (ret != AVSESSION_SUCCESS) {
        SLOGE("SetVolumeForZone failed ret=%{public}d zoneId=%{public}d", ret, zoneId_);
    }
}

void AVCastZoneVolumeProxy::SetSystemVolume(const AudioStandard::DeviceType deviceType,
    const AudioStandard::AudioVolumeType volumeType, const int32_t volumeLevel)
{
    if (volumeType != AudioStandard::STREAM_MUSIC) {
        SLOGI("volumeType=%{public}d is not media volume, keep local, skip cast forwarding", volumeType);
        return;
    }
    SLOGI("SetSystemVolume volumeLevel=%{public}d", volumeLevel);
    if (volumeLevel == lastSyncedVolume_.load()) {
        SLOGI("volumeLevel equals lastSyncedVolume, reverse sync loop, skip forwarding");
        return;
    }
    if (initialAudioPushGuardActive_.exchange(false)) {
        SLOGI("drop registration-time audio zone volume push volumeLevel=%{public}d lastSyncedVolume=%{public}d",
            volumeLevel, lastSyncedVolume_.load());
        return;
    }
    SendVolumeToCast(volumeLevel);
}

int32_t AVCastZoneVolumeProxy::GetSystemVolume(const AudioStandard::DeviceType deviceType,
    const AudioStandard::AudioVolumeType volumeType)
{
    SLOGI("GetSystemVolume lastSyncedVolume=%{public}d", lastSyncedVolume_.load());
    return lastSyncedVolume_.load();
}

void AVCastZoneVolumeProxy::SetVolumeRange(int32_t maxVolumeLevel, int32_t maxCastVolume)
{
    SLOGI("SetVolumeRange maxVolumeLevel=%{public}d maxCastVolume=%{public}d",
        maxVolumeLevel, maxCastVolume);
    CHECK_AND_RETURN_LOG(maxVolumeLevel > 0, "maxVolumeLevel is invalid");
    CHECK_AND_RETURN_LOG(maxCastVolume > 0, "maxCastVolume is invalid");
    maxVolumeLevel_ = maxVolumeLevel;
    maxCastVolume_ = maxCastVolume;
}

void AVCastZoneVolumeProxy::SetZoneInfo(int32_t zoneId, int32_t uid)
{
    SLOGI("SetZoneInfo zoneId=%{public}d uid=%{public}d", zoneId, uid);
    zoneId_ = zoneId;
    uid_ = uid;
}

void AVCastZoneVolumeProxy::UnbindCastController()
{
    if (castVolumeListener_ != nullptr && castController_ != nullptr) {
        castController_->UnRegisterControllerListener(castVolumeListener_);
    }
    castVolumeListener_ = nullptr;
    castController_ = nullptr;
}

int32_t AVCastZoneVolumeProxy::ConvertToCastVolume(int32_t volumeLevel) const
{
    if (maxVolumeLevel_ <= 0) {
        return 0;
    }
    return volumeLevel * maxCastVolume_ / maxVolumeLevel_;
}

int32_t AVCastZoneVolumeProxy::ConvertToLevel(int32_t castVolume, int32_t maxCastVolume) const
{
    if (maxCastVolume <= 0 || maxVolumeLevel_ <= 0) {
        return 0;
    }
    return castVolume * maxVolumeLevel_ / maxCastVolume;
}

void AVCastZoneVolumeProxy::SendVolumeToCast(int32_t volumeLevel)
{
    CHECK_AND_RETURN_LOG(maxVolumeLevel_ > 0, "maxVolumeLevel_ is invalid");
    int32_t castVolume = ConvertToCastVolume(volumeLevel);
    AVCastControlCommand command;
    CHECK_AND_RETURN_LOG(command.SetCommand(AVCastControlCommand::CAST_CONTROL_CMD_SET_VOLUME)
        == AVSESSION_SUCCESS, "SetCommand failed");
    CHECK_AND_RETURN_LOG(command.SetVolume(castVolume) == AVSESSION_SUCCESS, "SetVolume failed");
    auto castController = castController_;
    CHECK_AND_RETURN_LOG(castController != nullptr, "castController is nullptr");
    SLOGI("SendVolumeToCast volumeLevel=%{public}d castVolume=%{public}d", volumeLevel, castVolume);
    castController->SendControlCommand(command);
}
} // namespace OHOS::AVSession
