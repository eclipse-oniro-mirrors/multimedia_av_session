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

constexpr const char* MAX_CAST_VOLUME_KEY = "maxCastVolume";

void CastVolumeSyncListener::OnCastPlaybackStateChange(const AVPlaybackState& state)
{
    auto proxy = proxy_.lock();
    CHECK_AND_RETURN_LOG(proxy != nullptr, "volume proxy expired, skip sink volume sync");
    proxy->SyncVolumeFromCastState(state);
    proxy->SyncStreamStatusFromCastState(state);
}

void AVCastZoneVolumeProxy::SetCastController(std::shared_ptr<IAVCastControllerProxy> castController)
{
    SLOGI("SetCastController");
    CHECK_AND_RETURN_LOG(castController_ != castController, "same cast controller, skip rebind");
    UnbindCastController();
    CHECK_AND_RETURN_LOG(castController != nullptr, "castController is nullptr, sink volume sync inactive");
    // commit members only after the listener registers, a failed bind stays unbound for retry
    auto listener = std::make_shared<CastVolumeSyncListener>(weak_from_this());
    auto ret = castController->RegisterControllerListener(listener);
    CHECK_AND_RETURN_LOG(ret == AVSESSION_SUCCESS, "RegisterControllerListener failed ret=%{public}d", ret);
    castController_ = castController;
    castVolumeListener_ = listener;
}

void AVCastZoneVolumeProxy::SetSystemVolumeDegree(const AudioStandard::DeviceType deviceType,
    const AudioStandard::AudioVolumeType volumeType, const int32_t volumeDegree)
{
    if (volumeType != AudioStandard::STREAM_MUSIC) {
        SLOGI("volumeType=%{public}d is not media volume, keep local, skip cast forwarding", volumeType);
        return;
    }
    SLOGI("SetSystemVolumeDegree volumeDegree=%{public}d", volumeDegree);
    CHECK_AND_RETURN_LOG(volumeDegree >= 0 && volumeDegree <= maxVolumeDegree,
        "volumeDegree out of range");
    lastKnownDegree_.store(volumeDegree);
    if (initialAudioPushGuardActive_.exchange(false)) {
        SLOGI("drop registration-time audio zone volume push degree=%{public}d", volumeDegree);
        return;
    }
    CHECK_AND_RETURN_LOG(volumeDegree != lastAppliedDegree_.load(),
        "drop write-back echo degree=%{public}d", volumeDegree);
    SetDegreeToAudio(volumeDegree);
    SendDegreeToCast(volumeDegree);
}

int32_t AVCastZoneVolumeProxy::GetSystemVolume(const AudioStandard::DeviceType deviceType,
    const AudioStandard::AudioVolumeType volumeType)
{
    SLOGI("GetSystemVolume lastKnownDegree=%{public}d", lastKnownDegree_.load());
    return lastKnownDegree_.load();
}

void AVCastZoneVolumeProxy::OnVolumeChanged(int volume)
{
    SLOGI("OnVolumeChanged volume=%{public}d", volume);
    CHECK_AND_RETURN_LOG(volume >= 0 && volume <= maxVolumeDegree, "volume out of degree range");
    lastKnownDegree_.store(volume);
    SaveDegreeToAudio(volume);
}

bool AVCastZoneVolumeProxy::HasMaxCastVolume(const AVPlaybackState& state)
{
    auto extras = state.GetExtras();
    return extras != nullptr && extras->GetParam(MAX_CAST_VOLUME_KEY) != nullptr;
}

bool AVCastZoneVolumeProxy::GetMaxCastVolume(const AVPlaybackState& state, int32_t& maxCastVolume)
{
    auto extras = state.GetExtras();
    CHECK_AND_RETURN_RET_LOG(extras != nullptr, false, "no extras in playback state");
    AAFwk::IInteger* intValue = AAFwk::IInteger::Query(extras->GetParam(MAX_CAST_VOLUME_KEY));
    CHECK_AND_RETURN_RET_LOG(intValue != nullptr, false, "maxCastVolume param missing or not an Integer");
    int32_t parsed = AAFwk::Integer::Unbox(intValue);
    CHECK_AND_RETURN_RET_LOG(parsed >= 0 && parsed <= maxVolumeDegree, false, "maxCastVolume out of range");
    maxCastVolume = parsed;
    return true;
}

void AVCastZoneVolumeProxy::SyncVolumeFromCastState(const AVPlaybackState& state)
{
    if (!HasMaxCastVolume(state)) {
        SLOGD("not a volume change broadcast");
        return;
    }
    int32_t volume = state.GetVolume();
    CHECK_AND_RETURN_LOG(volume >= 0 && volume <= maxVolumeDegree, "volume out of degree range");
    OnVolumeChanged(volume);
}

void AVCastZoneVolumeProxy::SetZoneInfo(int32_t zoneId, int32_t uid)
{
    SLOGI("SetZoneInfo zoneId=%{public}d uid=%{public}d", zoneId, uid);
    zoneId_ = zoneId;
    uid_ = uid;
}

void AVCastZoneVolumeProxy::SetCastDeviceDescriptor(std::shared_ptr<AudioStandard::AudioDeviceDescriptor> deviceDesc)
{
    SLOGI("SetCastDeviceDescriptor");
    castDeviceDescriptor_ = deviceDesc;
}

void AVCastZoneVolumeProxy::SyncStreamStatusFromCastState(const AVPlaybackState& state)
{
    int32_t castState = state.GetState();
    bool isActive = castState == AVPlaybackState::PLAYBACK_STATE_PLAY;
    if (!isActive && castState != AVPlaybackState::PLAYBACK_STATE_PAUSE) {
        SLOGD("not a play/pause broadcast state=%{public}d", castState);
        return;
    }
    CHECK_AND_RETURN_LOG(castDeviceDescriptor_ != nullptr, "no cast device descriptor, skip stream status sync");
    int32_t ret = AudioAdapter::GetInstance().SetStreamStatusForFakeDevice(castDeviceDescriptor_, isActive);
    CHECK_AND_RETURN_LOG(ret == AVSESSION_SUCCESS, "SetStreamStatusForFakeDevice failed ret=%{public}d", ret);
}

void AVCastZoneVolumeProxy::UnbindCastController()
{
    if (castVolumeListener_ != nullptr && castController_ != nullptr) {
        castController_->UnRegisterControllerListener(castVolumeListener_);
    }
    castVolumeListener_ = nullptr;
    castController_ = nullptr;
}

void AVCastZoneVolumeProxy::SetDegreeToAudio(int32_t volumeDegree)
{
    lastAppliedDegree_.store(volumeDegree);
    int32_t ret = AudioAdapter::GetInstance().SetVolumeDegreeForZone(volumeDegree, uid_, zoneId_);
    CHECK_AND_RETURN_LOG(ret == AVSESSION_SUCCESS,
        "SetVolumeDegreeForZone failed ret=%{public}d zoneId=%{public}d", ret, zoneId_);
}

void AVCastZoneVolumeProxy::SaveDegreeToAudio(int32_t volumeDegree)
{
    // SaveVolumeDegree is silent: it never triggers the SetSystemVolumeDegree callback
    int32_t ret = AudioAdapter::GetInstance().SaveVolumeDegreeForZone(volumeDegree, uid_, zoneId_);
    CHECK_AND_RETURN_LOG(ret == AVSESSION_SUCCESS,
        "SaveVolumeDegreeForZone failed ret=%{public}d zoneId=%{public}d", ret, zoneId_);
}

void AVCastZoneVolumeProxy::SendDegreeToCast(int32_t volumeDegree)
{
    AVCastControlCommand command;
    CHECK_AND_RETURN_LOG(command.SetCommand(AVCastControlCommand::CAST_CONTROL_CMD_SET_VOLUME)
        == AVSESSION_SUCCESS, "SetCommand failed");
    CHECK_AND_RETURN_LOG(command.SetVolume(volumeDegree) == AVSESSION_SUCCESS, "SetVolume failed");
    auto castController = castController_;
    CHECK_AND_RETURN_LOG(castController != nullptr, "castController is nullptr");
    SLOGI("SendDegreeToCast volumeDegree=%{public}d", volumeDegree);
    castController->SendControlCommand(command);
}
} // namespace OHOS::AVSession
