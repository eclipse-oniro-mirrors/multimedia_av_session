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

#include "app_manager_adapter.h"
#include "audio_adapter.h"
#ifdef CASTPLUS_CAST_ENGINE_ENABLE
#include "av_router.h"
#endif
#include "avsession_errors.h"
#include "avsession_log.h"
#include "avsession_utils.h"
#include "int_wrapper.h"
#include "want_params.h"

#ifdef CASTPLUS_CAST_ENGINE_ENABLE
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
    CHECK_AND_RETURN_LOG(castController != nullptr, "castController is nullptr, sink volume sync inactive");
    {
        std::lock_guard lockGuard(castControllerMutex_);
        CHECK_AND_RETURN_LOG(castController_ != castController, "same cast controller, skip rebind");
    }
    UnbindCastController();
    // commit members only after the listener registers, a failed bind stays unbound for retry
    auto listener = std::make_shared<CastVolumeSyncListener>(weak_from_this());
    auto ret = castController->RegisterControllerListener(listener);
    CHECK_AND_RETURN_LOG(ret == AVSESSION_SUCCESS, "RegisterControllerListener failed ret=%{public}d", ret);
    {
        std::lock_guard lockGuard(castControllerMutex_);
        castController_ = castController;
        castVolumeListener_ = listener;
    }
}

int32_t AVCastZoneVolumeProxy::BindAudioZone(int64_t castHandle, const DeviceInfo& deviceInfo,
    std::shared_ptr<IAVCastControllerProxy> castController, int32_t uid, CastVolumeZoneInfo& zoneInfo)
{
    std::string networkId;
    CHECK_AND_RETURN_RET_LOG(AVRouter::GetInstance().GetRemoteNetWorkId(castHandle, deviceInfo.GetRealDeviceId(),
        networkId) == AVSESSION_SUCCESS && !networkId.empty(), AVSESSION_ERROR,
        "GetRemoteNetWorkId failed deviceId=%{public}s",
        AVSessionUtils::GetAnonyNetworkId(deviceInfo.GetRealDeviceId()).c_str());
    uint16_t castRemoteDeviceType = 0;
    CHECK_AND_RETURN_RET_LOG(AVRouter::GetInstance().GetRemoteDeviceType(castHandle, deviceInfo.GetRealDeviceId(),
        castRemoteDeviceType) == AVSESSION_SUCCESS, AVSESSION_ERROR, "GetRemoteDeviceType failed");

    zoneInfo.zoneId = AudioAdapter::GetInstance().CreateAudioZone(castVolumeZoneName);
    CHECK_AND_RETURN_RET_LOG(zoneInfo.zoneId > 0, AVSESSION_ERROR,
        "CreateAudioZone failed zoneId=%{public}d", zoneInfo.zoneId);
    zoneInfo.networkId = networkId;

    zoneInfo.hasInitialCastState = castController != nullptr &&
        castController->GetCastAVPlaybackState(zoneInfo.castPlaybackState) == AVSESSION_SUCCESS;
    int32_t maxCastVolume = AVCastZoneVolumeProxy::defaultMaxCastVolume;
    AVCastZoneVolumeProxy::GetMaxCastVolume(zoneInfo.castPlaybackState, maxCastVolume);
    zoneInfo.castDeviceDescriptor = AudioAdapter::GetInstance().CreateCastDeviceDescriptor(networkId,
        castRemoteDeviceType, zoneInfo.castPlaybackState.GetVolume());
    int32_t ret = AudioAdapter::GetInstance().SetAudioZoneVolumeConfig(castVolumeZoneName, maxCastVolume);
    if (ret != AVSESSION_SUCCESS) {
        SLOGE("SetAudioZoneVolumeConfig failed ret=%{public}d", ret);
        AudioAdapter::GetInstance().ReleaseAudioZone(zoneInfo.zoneId);
        return AVSESSION_ERROR;
    }

    std::vector<std::shared_ptr<AudioStandard::AudioDeviceDescriptor>> devices = { zoneInfo.castDeviceDescriptor };
    ret = AudioAdapter::GetInstance().BindDeviceToAudioZone(zoneInfo.zoneId, devices);
    if (ret != AVSESSION_SUCCESS) {
        SLOGE("BindDeviceToAudioZone failed ret=%{public}d", ret);
        AudioAdapter::GetInstance().ReleaseAudioZone(zoneInfo.zoneId);
        return AVSESSION_ERROR;
    }

    ret = AudioAdapter::GetInstance().AddUidToAudioZone(zoneInfo.zoneId, uid);
    if (ret != AVSESSION_SUCCESS) {
        SLOGE("AddUidToAudioZone failed ret=%{public}d", ret);
        AudioAdapter::GetInstance().UnBindDeviceToAudioZone(zoneInfo.zoneId, devices);
        AudioAdapter::GetInstance().ReleaseAudioZone(zoneInfo.zoneId);
        return AVSESSION_ERROR;
    }
    return AVSESSION_SUCCESS;
}

int32_t AVCastZoneVolumeProxy::Bind(int64_t castHandle, const DeviceInfo& deviceInfo,
    std::shared_ptr<IAVCastControllerProxy> castController, int32_t uid, int32_t pid)
{
    CHECK_AND_RETURN_RET_LOG(zoneId_.load() <= 0, AVSESSION_SUCCESS,
        "volume proxy already registered zoneId=%{public}d, skip", zoneId_.load());
    CastVolumeZoneInfo zoneInfo;
    CHECK_AND_RETURN_RET_LOG(BindAudioZone(castHandle, deviceInfo, castController, uid, zoneInfo)
        == AVSESSION_SUCCESS, AVSESSION_ERROR, "BindAudioZone failed");

    SetZoneInfo(zoneInfo.zoneId, uid);
    SetCastDeviceDescriptor(zoneInfo.castDeviceDescriptor);
    networkId_ = zoneInfo.networkId;
    // bind controller last so zone info is ready when cast volume callbacks race in
    SetCastController(castController);
    std::vector<std::shared_ptr<AudioStandard::AudioDeviceDescriptor>> devices = { zoneInfo.castDeviceDescriptor };

    int32_t ret = AudioAdapter::GetInstance().RegisterSystemVolumeProxy(zoneInfo.zoneId,
        AudioStandard::DEVICE_TYPE_SPEAKER, shared_from_this(), zoneInfo.networkId);
    if (ret != AVSESSION_SUCCESS) {
        SLOGE("RegisterSystemVolumeProxy failed ret=%{public}d", ret);
        UnbindCastController();
        AudioAdapter::GetInstance().RemoveUidFromAudioZone(zoneInfo.zoneId, uid);
        AudioAdapter::GetInstance().UnBindDeviceToAudioZone(zoneInfo.zoneId, devices);
        AudioAdapter::GetInstance().ReleaseAudioZone(zoneInfo.zoneId);
        return AVSESSION_ERROR;
    }

    AudioAdapter::GetInstance().SetAudioZonePlayState(zoneInfo.zoneId, true);
    // One-shot initial sync with the cast volume and status read at registration
    if (zoneInfo.hasInitialCastState) {
        SyncVolumeFromCastState(zoneInfo.castPlaybackState);
        SyncStreamStatusFromCastState(zoneInfo.castPlaybackState);
    }
    bool isForeground = !AppManagerAdapter::GetInstance().IsAppBackground(uid, pid);
    UpdateAdjustVolumeZone(isForeground);
    SLOGI("RegisterVolumeProxy success zoneId=%{public}d uid=%{public}d", zoneInfo.zoneId, uid);
    return AVSESSION_SUCCESS;
}

void AVCastZoneVolumeProxy::Unbind()
{
    if (zoneId_.load() <= 0) {
        return;
    }
    SLOGI("UnregisterVolumeProxy zoneId=%{public}d", zoneId_.load());
    AudioAdapter::GetInstance().UnRegisterSystemVolumeProxy(zoneId_.load(),
        AudioStandard::DEVICE_TYPE_SPEAKER, networkId_);
    AudioAdapter::GetInstance().RemoveUidFromAudioZone(zoneId_.load(), uid_.load());
    if (castDeviceDescriptor_ != nullptr) {
        AudioDeviceDescriptors devices = { castDeviceDescriptor_ };
        AudioAdapter::GetInstance().UnBindDeviceToAudioZone(zoneId_.load(), devices);
    }
    AudioAdapter::GetInstance().ReleaseAudioZone(zoneId_.load());
    AudioAdapter::GetInstance().SetAdjustVolumeForZone(0);
    UnbindCastController();
}

void AVCastZoneVolumeProxy::UpdateAdjustVolumeZone(bool isForeground)
{
    CHECK_AND_RETURN_LOG(zoneId_.load() > 0, "cast volume zone is not registered");
    int32_t adjustZoneId = isForeground ? zoneId_.load() : 0;
    int32_t ret = AudioAdapter::GetInstance().SetAdjustVolumeForZone(adjustZoneId);
    SLOGI("UpdateAdjustVolumeZone isForeground=%{public}d zoneId=%{public}d ret=%{public}d",
        isForeground, adjustZoneId, ret);
}

void AVCastZoneVolumeProxy::SetSystemVolumeDegree(const AudioStandard::DeviceType deviceType,
    const AudioStandard::AudioVolumeType volumeType, const int32_t volumeDegree)
{
    if (volumeType != AudioStandard::STREAM_MUSIC) {
        SLOGI("volumeType=%{public}d is not media volume, keep local, skip cast forwarding", volumeType);
        return;
    }
    SLOGI("SetSystemVolumeDegree volumeType=%{public}d volumeDegree=%{public}d",
        static_cast<int32_t>(volumeType), volumeDegree);
    CHECK_AND_RETURN_LOG(volumeDegree >= 0 && volumeDegree <= maxVolumeDegree,
        "volumeDegree out of range");
    lastKnownDegree_.store(volumeDegree);
    if (initialAudioPushGuardActive_.exchange(false)) {
        SLOGI("drop registration-time audio zone volume push degree=%{public}d", volumeDegree);
        return;
    }
    SendDegreeToCast(volumeDegree);
}

int32_t AVCastZoneVolumeProxy::GetSystemVolume(const AudioStandard::DeviceType deviceType,
    const AudioStandard::AudioVolumeType volumeType)
{
    SLOGI("GetSystemVolume lastKnownDegree=%{public}d", lastKnownDegree_.load());
    return lastKnownDegree_.load();
}

int32_t AVCastZoneVolumeProxy::SetMute(const AudioStandard::DeviceType deviceType,
    const AudioStandard::AudioVolumeType volumeType, const bool mute)
{
    SLOGI("SetMute volumeType=%{public}d mute=%{public}d", static_cast<int32_t>(volumeType), mute);
    if (volumeType != AudioStandard::STREAM_MUSIC) {
        SLOGI("volumeType=%{public}d is not media volume, skip cast mute forwarding", volumeType);
        return AVSESSION_SUCCESS;
    }
    SendMuteToCast();
    return AVSESSION_SUCCESS;
}

void AVCastZoneVolumeProxy::OnVolumeChanged(int volume)
{
    SLOGI("OnVolumeChanged volume=%{public}d", volume);
    CHECK_AND_RETURN_LOG(volume >= 0 && volume <= maxVolumeDegree, "volume out of degree range");
    CHECK_AND_RETURN_LOG(volume != lastBroadcastDegree_.load(), "skip repeated broadcast volume=%{public}d", volume);
    lastBroadcastDegree_.store(volume);
    if (forwardEchoPendingCount_.fetch_sub(1, std::memory_order_relaxed) > 0) {
        SLOGI("skip forward echo volume=%{public}d, keep lastKnownDegree=%{public}d",
            volume, lastKnownDegree_.load());
        return;
    }
    forwardEchoPendingCount_.store(0, std::memory_order_relaxed);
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
    zoneId_.store(zoneId);
    uid_.store(uid);
}

void AVCastZoneVolumeProxy::SetCastDeviceDescriptor(std::shared_ptr<AudioStandard::AudioDeviceDescriptor> deviceDesc)
{
    SLOGI("SetCastDeviceDescriptor");
    castDeviceDescriptor_ = deviceDesc;
}

void AVCastZoneVolumeProxy::SyncStreamStatusFromCastState(const AVPlaybackState& state)
{
    int32_t castState = state.GetState();
    bool isPlaying = castState == AVPlaybackState::PLAYBACK_STATE_PLAY;
    if (!isPlaying && castState != AVPlaybackState::PLAYBACK_STATE_PAUSE) {
        SLOGD("not a play/pause broadcast state=%{public}d", castState);
        return;
    }
    CHECK_AND_RETURN_LOG(zoneId_.load() > 0, "cast volume zone is not registered, skip play state sync");
    int32_t ret = AudioAdapter::GetInstance().SetAudioZonePlayState(zoneId_.load(), isPlaying);
    CHECK_AND_RETURN_LOG(ret == AVSESSION_SUCCESS, "SetAudioZonePlayState failed ret=%{public}d", ret);
}

void AVCastZoneVolumeProxy::UnbindCastController()
{
    std::shared_ptr<IAVCastControllerProxy> castController;
    std::shared_ptr<CastVolumeSyncListener> castVolumeListener;
    {
        std::lock_guard lockGuard(castControllerMutex_);
        castController = castController_;
        castVolumeListener = castVolumeListener_;
        castVolumeListener_ = nullptr;
        castController_ = nullptr;
    }
    if (castVolumeListener != nullptr && castController != nullptr) {
        castController->UnRegisterControllerListener(castVolumeListener);
    }
}

void AVCastZoneVolumeProxy::SetDegreeToAudio(int32_t volumeDegree)
{
    // SetVolumeDegree is loud: it applies the degree in the audio zone and triggers the
    // SetSystemVolumeDegree callback, which forwards the degree to the cast device
    int32_t ret = AudioAdapter::GetInstance().SetVolumeDegreeForZone(volumeDegree, uid_.load(), zoneId_.load());
    CHECK_AND_RETURN_LOG(ret == AVSESSION_SUCCESS,
        "SetVolumeDegreeForZone failed ret=%{public}d zoneId=%{public}d", ret, zoneId_.load());
}

void AVCastZoneVolumeProxy::SaveDegreeToAudio(int32_t volumeDegree)
{
    // SaveVolumeDegree is silent: it never triggers the SetSystemVolumeDegree callback
    int32_t ret = AudioAdapter::GetInstance().SaveVolumeDegreeForZone(volumeDegree, uid_.load(), zoneId_.load());
    CHECK_AND_RETURN_LOG(ret == AVSESSION_SUCCESS,
        "SaveVolumeDegreeForZone failed ret=%{public}d zoneId=%{public}d", ret, zoneId_.load());
}

void AVCastZoneVolumeProxy::SendDegreeToCast(int32_t volumeDegree)
{
    AVCastControlCommand command;
    CHECK_AND_RETURN_LOG(command.SetCommand(AVCastControlCommand::CAST_CONTROL_CMD_SET_VOLUME)
        == AVSESSION_SUCCESS, "SetCommand failed");
    CHECK_AND_RETURN_LOG(command.SetVolume(volumeDegree) == AVSESSION_SUCCESS, "SetVolume failed");
    std::shared_ptr<IAVCastControllerProxy> castController;
    {
        std::lock_guard lockGuard(castControllerMutex_);
        castController = castController_;
    }
    CHECK_AND_RETURN_LOG(castController != nullptr, "castController is nullptr");
    SLOGI("SendDegreeToCast volumeDegree=%{public}d", volumeDegree);
    castController->SendControlCommand(command);
    forwardEchoPendingCount_.fetch_add(1, std::memory_order_relaxed);
    lastBroadcastDegree_.store(-1);
}

void AVCastZoneVolumeProxy::SendMuteToCast()
{
    AVCastControlCommand command;
    CHECK_AND_RETURN_LOG(command.SetCommand(AVCastControlCommand::CAST_CONTROL_CMD_TOGGLE_MUTE)
        == AVSESSION_SUCCESS, "SetCommand failed");
    std::shared_ptr<IAVCastControllerProxy> castController;
    {
        std::lock_guard lockGuard(castControllerMutex_);
        castController = castController_;
    }
    CHECK_AND_RETURN_LOG(castController != nullptr, "castController is nullptr");
    castController->SendControlCommand(command);
}
} // namespace OHOS::AVSession
#endif
