/*
 * Copyright (c) 2022 Huawei Device Co., Ltd.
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
#include "audio_adapter.h"
#include "audio_system_manager.h"
#include "audio_system_client_policy_manager.h"
#include "audio_zone_manager.h"
#include "avsession_log.h"
#include "avsession_errors.h"
#include "parameters.h"

namespace OHOS::AVSession {
std::shared_ptr<AudioAdapter> AudioAdapter::instance_;
std::once_flag AudioAdapter::onceFlag_;

AudioAdapter& AudioAdapter::GetInstance()
{
    std::call_once(onceFlag_, [] {
        instance_ = std::make_shared<AudioAdapter>();
    });
    return *instance_;
}

AudioAdapter::AudioAdapter()
{
    SLOGD("construct");
}

AudioAdapter::~AudioAdapter()
{
    SLOGD("destroy");
}

void AudioAdapter::Init()
{
    SLOGI("register audio renderer event listener");
    auto streamManager = AudioStandard::AudioStreamManager::GetInstance();
    CHECK_AND_RETURN_LOG(streamManager != nullptr, "AudioStreamManager::GetInstance nullptr");
    auto ret = streamManager->RegisterAudioRendererEventListener(
        getpid(), shared_from_this());
    CHECK_AND_PRINT_LOG(ret == 0, "register audio renderer event listener failed!");
    AudioStandard::AudioRendererInfo rendererInfo = {};
    rendererInfo.streamUsage = AudioStandard::STREAM_USAGE_MUSIC;
    auto routingManager = AudioStandard::AudioRoutingManager::GetInstance();
    CHECK_AND_RETURN_LOG(routingManager != nullptr, "AudioRoutingManager::GetInstance nullptr");
    ret = routingManager->SetPreferredOutputDeviceChangeCallback(
        rendererInfo, shared_from_this());
    CHECK_AND_PRINT_LOG(ret == 0, "register audio device changed event listener failed!");
    isCastableDevice_ = system::GetBoolParameter("const.audio.volume_apply_to_all", false);

    AudioStandard::AudioVolumeType streamType = AudioStandard::AudioVolumeType::STREAM_MUSIC;
    auto systemManager = AudioStandard::AudioSystemManager::GetInstance();
    CHECK_AND_RETURN_LOG(systemManager != nullptr, "AudioSystemManager::GetInstance nullptr");
    volumeMax_ = systemManager->GetMaxVolume(streamType);
    volumeMin_ = systemManager->GetMinVolume(streamType);
}

void AudioAdapter::AddStreamRendererStateListener(const StateListener& listener)
{
    std::lock_guard lockGuard(listenersLock_);
    listeners_.push_back(listener);
}

void AudioAdapter::AddDeviceChangeListener(const PreferOutputDeviceChangeListener& listener)
{
    std::lock_guard lockGuard(listenersLock_);
    deviceChangeListeners_.push_back(listener);
}

void AudioAdapter::AddPreferredOutputDeviceChangeCallback(
    std::shared_ptr<AudioStandard::AudioPreferredOutputDeviceChangeCallback> callback)
{
    std::lock_guard lockGuard(listenersLock_);
    auto it = std::find_if(preferredOutputDeviceCallbacks_.begin(), preferredOutputDeviceCallbacks_.end(),
        [&callback](const std::shared_ptr<AudioStandard::AudioPreferredOutputDeviceChangeCallback>& item) {
            return item.get() == callback.get();
        });
    CHECK_AND_RETURN_LOG(it == preferredOutputDeviceCallbacks_.end(), "already has callback");
    preferredOutputDeviceCallbacks_.push_back(callback);
    SLOGD("add callback done");
}

void AudioAdapter::RemovePreferredOutputDeviceChangeCallback(
    std::shared_ptr<AudioStandard::AudioPreferredOutputDeviceChangeCallback> callback)
{
    std::lock_guard lockGuard(listenersLock_);
    auto it = std::find_if(preferredOutputDeviceCallbacks_.begin(), preferredOutputDeviceCallbacks_.end(),
        [&callback](const std::shared_ptr<AudioStandard::AudioPreferredOutputDeviceChangeCallback>& item) {
            return item.get() == callback.get();
        });
    CHECK_AND_RETURN_LOG(it != preferredOutputDeviceCallbacks_.end(), "no callback found");
    preferredOutputDeviceCallbacks_.erase(it);
    SLOGD("remove callback done");
}

int32_t AudioAdapter::MuteAudioStream(int32_t uid, int32_t pid)
{
    if (isCastableDevice_) {
        SLOGI("PC no need mute");
        return AVSESSION_ERROR;
    }
    std::vector<std::shared_ptr<AudioStandard::AudioRendererChangeInfo>> audioRendererChangeInfo;
    auto ret = AudioStandard::AudioStreamManager::GetInstance()->GetCurrentRendererChangeInfos(audioRendererChangeInfo);
    CHECK_AND_RETURN_RET_LOG(ret == 0, AVSESSION_ERROR, "get renderer state failed!");
    auto muteRet = AVSESSION_ERROR;
    for (const auto& info : audioRendererChangeInfo) {
        if ((info->clientUID == uid && info->clientPid == pid) &&
            info->rendererState == AudioStandard::RENDERER_RUNNING && !info->backMute &&
            (std::count(BACKGROUND_MUTE_STREAM_USAGE.begin(), BACKGROUND_MUTE_STREAM_USAGE.end(),
                info->rendererInfo.streamUsage) != 0)) {
            SLOGI("mute uid=%{public}d pid=%{public}d stream usage %{public}d renderer state is %{public}d",
                uid, pid, info->rendererInfo.streamUsage, info->rendererState);
            auto ret = AudioStandard::AudioSystemManager::GetInstance()->UpdateStreamState(
                uid, AudioStandard::StreamSetState::STREAM_MUTE, info->rendererInfo.streamUsage);
            CHECK_AND_RETURN_RET_LOG(ret == 0, AVSESSION_ERROR, "mute uid=%{public}d failed!", uid);
            muteRet = AVSESSION_SUCCESS;
        }
    }
    return muteRet;
}

int32_t AudioAdapter::UnMuteAudioStream(int32_t uid)
{
    if (isCastableDevice_) {
        SLOGI("PC no need unmute");
        return AVSESSION_ERROR;
    }
    std::vector<std::shared_ptr<AudioStandard::AudioRendererChangeInfo>> audioRendererChangeInfo;
    auto ret = AudioStandard::AudioStreamManager::GetInstance()->GetCurrentRendererChangeInfos(audioRendererChangeInfo);
    CHECK_AND_RETURN_RET_LOG(ret == 0, AVSESSION_ERROR, "get renderer state failed!");
    for (const auto& info : audioRendererChangeInfo) {
        if (info->clientUID == uid && info->rendererState == AudioStandard::RENDERER_RUNNING && info->backMute) {
            SLOGI("unmute uid=%{public}d stream usage %{public}d renderer state is %{public}d",
                uid, info->rendererInfo.streamUsage, info->rendererState);
            auto ret = AudioStandard::AudioSystemManager::GetInstance()->UpdateStreamState(
                uid, AudioStandard::StreamSetState::STREAM_UNMUTE, info->rendererInfo.streamUsage);
            CHECK_AND_RETURN_RET_LOG(ret == 0, AVSESSION_ERROR, "unmute uid=%{public}d failed!", uid);
        }
    }
    return AVSESSION_SUCCESS;
}

int32_t AudioAdapter::UnMuteAudioStream(int32_t uid, AudioStandard::StreamUsage usage)
{
    if (isCastableDevice_) {
        SLOGI("PC no need unmute");
        return AVSESSION_ERROR;
    }
    SLOGI("usage unmute uid=%{public}d stream usage %{public}d", uid, usage);
    auto ret = AudioStandard::AudioSystemManager::GetInstance()->UpdateStreamState(
        uid, AudioStandard::StreamSetState::STREAM_UNMUTE, usage);
    CHECK_AND_RETURN_RET_LOG(ret == 0, AVSESSION_ERROR, "unmute uid=%{public}d failed!", uid);
    return AVSESSION_SUCCESS;
}

int32_t AudioAdapter::MuteAudioStream(int32_t uid, AudioStandard::StreamUsage usage)
{
    if (isCastableDevice_) {
        SLOGI("PC no need mute");
        return AVSESSION_ERROR;
    }
    if (std::count(BACKGROUND_MUTE_STREAM_USAGE.begin(), BACKGROUND_MUTE_STREAM_USAGE.end(), usage) == 0) {
        SLOGI("mute uid=%{public}d stream usage=%{public}d uncontrolled, return", uid, usage);
        return AVSESSION_ERROR;
    }
    auto systemManager = AudioStandard::AudioSystemManager::GetInstance();
    CHECK_AND_RETURN_RET_LOG(systemManager != nullptr, AVSESSION_ERROR, "AudioSystemManager::GetInstance nullptr");
    auto ret = systemManager->UpdateStreamState(
        uid, AudioStandard::StreamSetState::STREAM_MUTE, usage);
    CHECK_AND_RETURN_RET_LOG(ret == 0, AVSESSION_ERROR, "mute uid=%{public}d failed!", uid);
    return AVSESSION_SUCCESS;
}

int32_t AudioAdapter::PauseAudioStream(int32_t uid, AudioStandard::StreamUsage usage)
{
    auto systemManager = AudioStandard::AudioSystemManager::GetInstance();
    CHECK_AND_RETURN_RET_LOG(systemManager != nullptr, AVSESSION_ERROR, "AudioSystemManager::GetInstance nullptr");
    auto ret = systemManager->UpdateStreamState(
        uid, AudioStandard::StreamSetState::STREAM_PAUSE, usage);
    CHECK_AND_RETURN_RET_LOG(ret == 0, AVSESSION_ERROR, "pause uid=%{public}d failed!", uid);
    return AVSESSION_SUCCESS;
}

int32_t AudioAdapter::NotifyLoopbackClose(int32_t uid)
{
    auto ret = AudioStandard::AudioSystemClientPolicyManager::GetInstance().NotifyLoopbackClose(uid);
    CHECK_AND_RETURN_RET_LOG(ret == AVSESSION_SUCCESS, AVSESSION_ERROR,
        "NotifyLoopbackClose uid:%{public}d failed!", uid);
    return AVSESSION_SUCCESS;
}

void AudioAdapter::OnRendererStateChange(const AudioRendererChangeInfos& infos)
{
    std::lock_guard lockGuard(listenersLock_);
    for (const auto& listener : listeners_) {
        if (listener) {
            listener(infos);
        }
    }
}

void AudioAdapter::OnDeviceChange(const DeviceChangeAction& deviceChangeAction)
{
}

void AudioAdapter::OnAvailableDeviceChange(const AudioStandard::AudioDeviceUsage usage,
    const AudioStandard::DeviceChangeAction& deviceChangeAction)
{
    if (AudioStandard::DeviceChangeType::CONNECT == deviceChangeAction.type) {
        SLOGI("receive connect available device change");
    } else {
        SLOGI("receive disconnect available device change");
    }
    AudioDeviceDescriptors deviceDescriptors = GetAvailableDevices();
    for (auto& device : deviceDescriptors) {
        CHECK_AND_CONTINUE(device != nullptr);
        SLOGI("OnDeviceChange output deviceCategory_ %{public}d, deviceType_ %{public}d",
            static_cast<int32_t>(device->deviceCategory_), static_cast<int32_t>(device->deviceType_));
    }
    std::lock_guard lockGuard(callbackLock_);
    CHECK_AND_RETURN_LOG(availableDeviceChangeCallbackFunc_ != nullptr, "get availableDeviceChangeCallbackFunc null");
    availableDeviceChangeCallbackFunc_(deviceDescriptors);
}

void AudioAdapter::OnPreferredOutputDeviceUpdated(const AudioDeviceDescriptors& desc)
{
    std::lock_guard lockGuard(listenersLock_);
    for (const auto& listener : deviceChangeListeners_) {
        if (listener) {
            listener(desc);
        }
    }
    for (const auto& callback : preferredOutputDeviceCallbacks_) {
        if (callback != nullptr) {
            callback->OnPreferredOutputDeviceUpdated(desc);
        }
    }
}

bool AudioAdapter::GetRendererRunning(int32_t uid, int32_t pid)
{
    std::vector<std::shared_ptr<AudioStandard::AudioRendererChangeInfo>> audioRendererChangeInfo;
    auto ret = AudioStandard::AudioStreamManager::GetInstance()->GetCurrentRendererChangeInfos(audioRendererChangeInfo);
    CHECK_AND_RETURN_RET_LOG(ret == 0, false, "get renderer state failed!");
    for (const auto& info : audioRendererChangeInfo) {
        CHECK_AND_RETURN_RET_LOG(!(info->clientUID == uid && info->clientPid == pid &&
            info->rendererState == AudioStandard::RENDERER_RUNNING), true,
            "find uid=%{public}d pid=%{public}d renderer state is %{public}d", uid, pid, info->rendererState);
    }

    return false;
}

int32_t AudioAdapter::SetVolume(int32_t volume)
{
    AudioStandard::AudioVolumeType streamType = AudioStandard::AudioVolumeType::STREAM_MUSIC;
    int32_t volumeNum = std::min(volumeMax_, std::max(volume, volumeMin_));
    auto ret = AudioStandard::AudioSystemManager::GetInstance()->SetVolume(streamType, volumeNum);
    CHECK_AND_RETURN_RET_LOG(ret == AVSESSION_SUCCESS, ret, "SetVolume failed");
    return AVSESSION_SUCCESS;
}

int32_t AudioAdapter::GetVolume()
{
    AudioStandard::AudioVolumeType streamType = AudioStandard::AudioVolumeType::STREAM_MUSIC;
    return AudioStandard::AudioSystemManager::GetInstance()->GetVolume(streamType);
}

int32_t AudioAdapter::SetVolumeDegreeForZone(int32_t volumeDegree, int32_t uid, int32_t zoneId)
{
    SLOGI("SetVolumeDegreeForZone volumeDegree=%{public}d uid=%{public}d zoneId=%{public}d",
        volumeDegree, uid, zoneId);
    auto systemManager = AudioStandard::AudioSystemManager::GetInstance();
    CHECK_AND_RETURN_RET_LOG(systemManager != nullptr, AVSESSION_ERROR,
        "AudioSystemManager::GetInstance nullptr");
    auto ret = systemManager->SetVolumeDegree(AudioStandard::AudioVolumeType::STREAM_MUSIC,
        volumeDegree, uid, zoneId);
    CHECK_AND_RETURN_RET_LOG(ret == AVSESSION_SUCCESS, ret, "SetVolumeDegree for zone failed");
    return AVSESSION_SUCCESS;
}

int32_t AudioAdapter::SaveVolumeDegreeForZone(int32_t volumeDegree, int32_t uid, int32_t zoneId)
{
    SLOGI("SaveVolumeDegreeForZone volumeDegree=%{public}d uid=%{public}d zoneId=%{public}d",
        volumeDegree, uid, zoneId);
    auto systemManager = AudioStandard::AudioSystemManager::GetInstance();
    CHECK_AND_RETURN_RET_LOG(systemManager != nullptr, AVSESSION_ERROR,
        "AudioSystemManager::GetInstance nullptr");
    auto ret = systemManager->SaveVolumeDegree(AudioStandard::AudioVolumeType::STREAM_MUSIC,
        volumeDegree, uid, zoneId);
    CHECK_AND_RETURN_RET_LOG(ret == AVSESSION_SUCCESS, ret, "SaveVolumeDegree for zone failed");
    return AVSESSION_SUCCESS;
}

int32_t AudioAdapter::SetAdjustVolumeForZone(int32_t zoneId)
{
    SLOGI("SetAdjustVolumeForZone zoneId=%{public}d", zoneId);
    auto systemManager = AudioStandard::AudioSystemManager::GetInstance();
    CHECK_AND_RETURN_RET_LOG(systemManager != nullptr, AVSESSION_ERROR,
        "AudioSystemManager::GetInstance nullptr");
    auto ret = systemManager->SetAdjustVolumeForZone(zoneId);
    CHECK_AND_RETURN_RET_LOG(ret == AVSESSION_SUCCESS, ret, "SetAdjustVolumeForZone failed");
    return AVSESSION_SUCCESS;
}

std::shared_ptr<AudioDeviceDescriptor> AudioAdapter::CreateCastDeviceDescriptor(const std::string& networkId,
    uint16_t remoteDeviceType, int32_t controlInitVolume)
{
    auto descriptor = std::make_shared<AudioStandard::AudioDeviceDescriptor>();
    descriptor->isFake_ = true;
    descriptor->networkId_ = networkId;
    descriptor->deviceRole_ = AudioStandard::OUTPUT_DEVICE;
    descriptor->deviceType_ = AudioStandard::DEVICE_TYPE_SPEAKER;
    descriptor->dmDeviceType_ = remoteDeviceType;
    descriptor->volumeBehavior_.controlMode = AudioStandard::PASS_THROUGH_MODE;
    descriptor->volumeBehavior_.controlInitVolume = controlInitVolume;
    descriptor->volumeBehavior_.isVolumeControlDisabled = true;
    SLOGI("CreateCastDeviceDescriptor dmDeviceType=%{public}d initVolume=%{public}d",
        remoteDeviceType, controlInitVolume);
    return descriptor;
}

int32_t AudioAdapter::SetAudioZonePlayState(int32_t zoneId, bool isPlaying)
{
    SLOGI("SetAudioZonePlayState zoneId=%{public}d isPlaying=%{public}d", zoneId, isPlaying);
    auto systemManager = AudioStandard::AudioSystemManager::GetInstance();
    CHECK_AND_RETURN_RET_LOG(systemManager != nullptr, AVSESSION_ERROR,
        "AudioSystemManager::GetInstance nullptr");
    auto ret = systemManager->SetAudioZonePlayState(zoneId, isPlaying);
    CHECK_AND_RETURN_RET_LOG(ret == AVSESSION_SUCCESS, ret, "SetAudioZonePlayState failed");
    return AVSESSION_SUCCESS;
}

int32_t AudioAdapter::CreateAudioZone(const std::string& zoneName)
{
    auto zoneManager = AudioStandard::AudioZoneManager::GetInstance();
    CHECK_AND_RETURN_RET_LOG(zoneManager != nullptr, AVSESSION_ERROR,
        "AudioZoneManager::GetInstance nullptr");
    AudioStandard::AudioZoneContext context;
    int32_t zoneId = zoneManager->CreateAudioZone(zoneName, context);
    SLOGI("CreateAudioZone zoneName=%{public}s zoneId=%{public}d", zoneName.c_str(), zoneId);
    return zoneId;
}

int32_t AudioAdapter::SetAudioZoneVolumeConfig(const std::string& zoneName, int32_t maxVolume)
{
    auto zoneManager = AudioStandard::AudioZoneManager::GetInstance();
    CHECK_AND_RETURN_RET_LOG(zoneManager != nullptr, AVSESSION_ERROR,
        "AudioZoneManager::GetInstance nullptr");
    // Media playback streams (MUSIC/MOVIE/AUDIOBOOK/GAME StreamUsage) are all merged into the
    // MEDIA volume type (STREAM_MUSIC) on the volume-type layer, so one config covers them all.
    AudioStandard::AudioZoneVolumeConfig config;
    config.volumeType = AudioStandard::AudioVolumeType::STREAM_MUSIC;
    config.maxVolume = maxVolume;
    std::vector<AudioStandard::AudioZoneVolumeConfig> configs = { config };
    auto ret = zoneManager->SetAudioZoneVolumeConfig(zoneName, configs);
    CHECK_AND_RETURN_RET_LOG(ret == AVSESSION_SUCCESS, ret,
        "SetAudioZoneVolumeConfig failed zoneName=%{public}s", zoneName.c_str());
    SLOGI("SetAudioZoneVolumeConfig zoneName=%{public}s maxVolume=%{public}d",
        zoneName.c_str(), maxVolume);
    return AVSESSION_SUCCESS;
}

void AudioAdapter::ReleaseAudioZone(int32_t zoneId)
{
    auto zoneManager = AudioStandard::AudioZoneManager::GetInstance();
    CHECK_AND_RETURN_LOG(zoneManager != nullptr, "AudioZoneManager::GetInstance nullptr");
    zoneManager->ReleaseAudioZone(zoneId);
}

int32_t AudioAdapter::BindDeviceToAudioZone(int32_t zoneId, const AudioDeviceDescriptors& devices)
{
    auto zoneManager = AudioStandard::AudioZoneManager::GetInstance();
    CHECK_AND_RETURN_RET_LOG(zoneManager != nullptr, AVSESSION_ERROR,
        "AudioZoneManager::GetInstance nullptr");
    return zoneManager->BindDeviceToAudioZone(zoneId, devices);
}

int32_t AudioAdapter::UnBindDeviceToAudioZone(int32_t zoneId, const AudioDeviceDescriptors& devices)
{
    auto zoneManager = AudioStandard::AudioZoneManager::GetInstance();
    CHECK_AND_RETURN_RET_LOG(zoneManager != nullptr, AVSESSION_ERROR,
        "AudioZoneManager::GetInstance nullptr");
    return zoneManager->UnBindDeviceToAudioZone(zoneId, devices);
}

int32_t AudioAdapter::AddUidToAudioZone(int32_t zoneId, int32_t uid)
{
    auto zoneManager = AudioStandard::AudioZoneManager::GetInstance();
    CHECK_AND_RETURN_RET_LOG(zoneManager != nullptr, AVSESSION_ERROR,
        "AudioZoneManager::GetInstance nullptr");
    return zoneManager->AddUidToAudioZone(zoneId, uid);
}

int32_t AudioAdapter::RemoveUidFromAudioZone(int32_t zoneId, int32_t uid)
{
    auto zoneManager = AudioStandard::AudioZoneManager::GetInstance();
    CHECK_AND_RETURN_RET_LOG(zoneManager != nullptr, AVSESSION_ERROR,
        "AudioZoneManager::GetInstance nullptr");
    return zoneManager->RemoveUidFromAudioZone(zoneId, uid);
}

int32_t AudioAdapter::RegisterSystemVolumeProxy(int32_t zoneId, AudioStandard::DeviceType deviceType,
    const std::shared_ptr<AudioStandard::AudioZoneVolumeProxy>& proxy, const std::string& networkId)
{
    auto zoneManager = AudioStandard::AudioZoneManager::GetInstance();
    CHECK_AND_RETURN_RET_LOG(zoneManager != nullptr, AVSESSION_ERROR,
        "AudioZoneManager::GetInstance nullptr");
    return zoneManager->RegisterSystemVolumeProxy(zoneId, deviceType, proxy, networkId);
}

int32_t AudioAdapter::UnRegisterSystemVolumeProxy(int32_t zoneId, AudioStandard::DeviceType deviceType,
    const std::string& networkId)
{
    auto zoneManager = AudioStandard::AudioZoneManager::GetInstance();
    CHECK_AND_RETURN_RET_LOG(zoneManager != nullptr, AVSESSION_ERROR,
        "AudioZoneManager::GetInstance nullptr");
    return zoneManager->UnRegisterSystemVolumeProxy(zoneId, deviceType, networkId);
}

int32_t AudioAdapter::RegisterVolumeKeyEventCallback(const std::function<void(int32_t)>& callback)
{
    volumeCallback_ = std::make_shared<AudioVolumeKeyEventCallback>(callback);
    int32_t ret = AudioStandard::AudioSystemManager::GetInstance()->RegisterVolumeKeyEventCallback(
        getpid(), volumeCallback_);
    CHECK_AND_RETURN_RET_LOG(ret == AVSESSION_SUCCESS, ret, "RegisterVolumeKeyEventCallback failed");
    return AVSESSION_SUCCESS;
}

int32_t AudioAdapter::UnregisterVolumeKeyEventCallback()
{
    int32_t ret = AudioStandard::AudioSystemManager::GetInstance()->UnregisterVolumeKeyEventCallback(
        getpid(), volumeCallback_);
    CHECK_AND_RETURN_RET_LOG(ret == AVSESSION_SUCCESS, ret, "UnregisterVolumeKeyEventCallback failed");
    return AVSESSION_SUCCESS;
}

AudioDeviceDescriptors AudioAdapter::GetAvailableDevices()
{
    AudioDeviceDescriptors outDeviceDescriptors;
    AudioDeviceDescriptors devices = AudioStandard::AudioRoutingManager::GetInstance()->GetAvailableDevices(
        AudioStandard::AudioDeviceUsage::MEDIA_OUTPUT_DEVICES);
    for (auto& device : devices) {
        SLOGI("GetAvailableDevices output deviceCategory_ %{public}d, deviceType_ %{public}d",
            static_cast<int32_t>(device->deviceCategory_), static_cast<int32_t>(device->deviceType_));
        outDeviceDescriptors.push_back(device);
    }
    return outDeviceDescriptors;
}

int32_t AudioAdapter::SetAvailableDeviceChangeCallback(const AudioDeviceDescriptorsCallbackFunc& callback)
{
    {
        std::lock_guard lockGuard(callbackLock_);
        availableDeviceChangeCallbackFunc_ = callback;
    }
    auto ret = AudioStandard::AudioSystemManager::GetInstance()->SetAvailableDeviceChangeCallback(
        AudioStandard::AudioDeviceUsage::MEDIA_OUTPUT_DEVICES, shared_from_this());
    CHECK_AND_RETURN_RET_LOG(ret == AVSESSION_SUCCESS, ret, "SetAvailableDeviceChangeCallback failed");
    return AVSESSION_SUCCESS;
}

int32_t AudioAdapter::UnsetAvailableDeviceChangeCallback()
{
    auto systemManager = AudioStandard::AudioSystemManager::GetInstance();
    CHECK_AND_RETURN_RET_LOG(systemManager != nullptr, AVSESSION_ERROR,
        "AudioSystemManager::GetInstance() return nullptr");
    auto ret = systemManager->UnsetAvailableDeviceChangeCallback(
        AudioStandard::AudioDeviceUsage::MEDIA_OUTPUT_DEVICES);
    CHECK_AND_RETURN_RET_LOG(ret == AVSESSION_SUCCESS, ret, "UnsetAvailableDeviceChangeCallback failed");
    return AVSESSION_SUCCESS;
}

int32_t AudioAdapter::RegisterAllowedPlaybackCallback(const std::function<bool(int32_t, int32_t)>& callback)
{
    playbackCallback_ = std::make_shared<AudioAllowedPlaybackCallback>(callback);
    int32_t ret = AudioStandard::AudioSystemManager::GetInstance()->SetQueryAllowedPlaybackCallback(playbackCallback_);
    CHECK_AND_RETURN_RET_LOG(ret == AVSESSION_SUCCESS, ret, "RegisterAllowedPlaybackCallback failed");
    return AVSESSION_SUCCESS;
}

AudioDeviceDescriptors AudioAdapter::GetDevices()
{
    auto systemManager = AudioStandard::AudioSystemManager::GetInstance();
    CHECK_AND_RETURN_RET_LOG(systemManager != nullptr, AudioDeviceDescriptors(),
        "AudioSystemManager::GetInstance nullptr");
    auto devices = systemManager->GetDevices(
        AudioStandard::DeviceFlag::OUTPUT_DEVICES_FLAG);
    for (auto& device : devices) {
        SLOGI("GetDevices output deviceCategory_ %{public}d, deviceType_ %{public}d",
            static_cast<int32_t>(device->deviceCategory_), static_cast<int32_t>(device->deviceType_));
    }
    return devices;
}

int32_t AudioAdapter::SetDeviceChangeCallback()
{
    auto systemManager = AudioStandard::AudioSystemManager::GetInstance();
    CHECK_AND_RETURN_RET_LOG(systemManager != nullptr, AVSESSION_ERROR, "AudioSystemManager::GetInstance nullptr");
    auto ret = systemManager->SetDeviceChangeCallback(
        AudioStandard::DeviceFlag::OUTPUT_DEVICES_FLAG, shared_from_this());
    CHECK_AND_RETURN_RET_LOG(ret == AVSESSION_SUCCESS, ret, "SetDeviceChangeCallback failed");
    return AVSESSION_SUCCESS;
}

int32_t AudioAdapter::UnsetDeviceChangeCallback()
{
    auto systemManager = AudioStandard::AudioSystemManager::GetInstance();
    CHECK_AND_RETURN_RET_LOG(systemManager != nullptr, AVSESSION_ERROR, "AudioSystemManager::GetInstance nullptr");
    auto ret = systemManager->UnsetDeviceChangeCallback(
        AudioStandard::DeviceFlag::OUTPUT_DEVICES_FLAG, shared_from_this());
    CHECK_AND_RETURN_RET_LOG(ret == AVSESSION_SUCCESS, ret, "UnsetDeviceChangeCallback failed");
    return AVSESSION_SUCCESS;
}

AudioDeviceDescriptors AudioAdapter::GetPreferredOutputDeviceForRendererInfo()
{
    AudioStandard::AudioRendererInfo rendererInfo = {};
    rendererInfo.streamUsage = AudioStandard::STREAM_USAGE_MUSIC;
    AudioDeviceDescriptors outDeviceDescriptors;
    auto routingManager = AudioStandard::AudioRoutingManager::GetInstance();
    CHECK_AND_RETURN_RET_LOG(routingManager != nullptr, AudioDeviceDescriptors(),
        "AudioRoutingManager::GetInstance nullptr");
    auto ret = routingManager->GetPreferredOutputDeviceForRendererInfo(
        rendererInfo, outDeviceDescriptors);
    CHECK_AND_RETURN_RET_LOG(ret == AVSESSION_SUCCESS, AudioDeviceDescriptors{},
        "GetPreferredOutputDeviceForRendererInfo failed");
    for (auto& device : outDeviceDescriptors) {
        SLOGI("preferred output deviceCategory_ %{public}d, deviceType_ %{public}d",
            static_cast<int32_t>(device->deviceCategory_), static_cast<int32_t>(device->deviceType_));
    }
    return outDeviceDescriptors;
}

AudioDeviceDescriptorWithSptr AudioAdapter::FindRenderDeviceForUsage(const AudioDeviceDescriptors& devices,
    const AudioDeviceDescriptorWithSptr& desc)
{
    CHECK_AND_RETURN_RET_LOG(desc != nullptr, nullptr, "desc is nullptr");
    auto itr = std::find_if(devices.cbegin(), devices.cend(), [&desc](const auto &device) {
        return (desc->deviceType_ == device->deviceType_) &&
            (desc->macAddress_ == device->macAddress_) &&
            (desc->networkId_ == device->networkId_) &&
            (!AudioStandard::IsUsb(desc->deviceType_) || desc->deviceRole_ == device->deviceRole_);
    });
    return itr != devices.cend() ? *itr : nullptr;
}

int32_t AudioAdapter::SelectOutputDevice(const AudioDeviceDescriptorWithSptr& desc)
{
    AudioDeviceDescriptorWithSptr device = FindRenderDeviceForUsage(GetAvailableDevices(), desc);
    CHECK_AND_RETURN_RET_LOG(device != nullptr, AVSESSION_ERROR, "Give device invaild");
    
    AudioDeviceDescriptors deviceDescriptorVector { device };
    auto ret = AudioStandard::AudioSystemManager::GetInstance()->SelectOutputDevice(deviceDescriptorVector);
    CHECK_AND_RETURN_RET_LOG(ret == AVSESSION_SUCCESS, ret, "SelectOutputDevice failed");
    return AVSESSION_SUCCESS;
}
}
