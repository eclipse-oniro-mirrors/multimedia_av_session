/*
 * Copyright (c) 2023 Huawei Device Co., Ltd.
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

#include "migrate_avsession_manager.h"

#include "softbus/softbus_session_utils.h"

namespace OHOS::AVSession {
MigrateAVSessionManager& MigrateAVSessionManager::GetInstance()
{
    static MigrateAVSessionManager migrateAVSessionManager;
    return migrateAVSessionManager;
}

void MigrateAVSessionManager::CreateLocalSessionStub(std::string scene, std::shared_ptr<MigrateAVSessionServer> server)
{
    SLOGI("enter CreateLocalSessionStub");
    if (scene.find(migrateSceneSuperLauncher) != 0 && migrateSceneNext != scene) {
        SLOGW("CreateLocalSessionStub error, scene: %{public}s", scene.c_str());
        return;
    }
    std::lock_guard lockGuard(migrateServerMapLock_);
    auto it = serverMap_.find(scene);
    if (it != serverMap_.end()) {
        SLOGW("find and return");
        return;
    }
    softBusDistributedDataMgr_->Init();
    IncSoftBusRef();
    softBusDistributedDataMgr_->CreateServer(server);
    serverMap_.insert({ scene, server });
}

void MigrateAVSessionManager::ReleaseLocalSessionStub(std::string scene)
{
    SLOGI("enter ReleaseLocalSessionStub");
    if (scene.find(migrateSceneSuperLauncher) != 0 && migrateSceneNext != scene) {
        SLOGW("not ReleaseLocalSessionStub: scene: %{public}s", scene.c_str());
        return;
    }
    std::lock_guard lockGuard(migrateServerMapLock_);
    auto it = serverMap_.find(scene);
    if (it == serverMap_.end()) {
        SLOGW("not find and return");
        return;
    }

    softBusDistributedDataMgr_->ReleaseServer(it->second);
    DecSoftBusRef();
    serverMap_.erase(scene);
}

void MigrateAVSessionManager::CreateRemoteSessionProxy(std::string &networkId, std::string scene,
    std::shared_ptr<MigrateAVSessionProxy> proxy)
{
    SLOGI("enter CreateRemoteSessionProxy networkId:%{public}s scene:%{public}s",
        SoftbusSessionUtils::AnonymizeDeviceId(networkId).c_str(), scene.c_str());
    if (proxy == nullptr || networkId.c_str() == nullptr || networkId.empty()) {
        SLOGW("CreateRemoteSessionProxy error, invalid params");
        return;
    }
    if (scene.find(migrateSceneSuperLauncher) != 0 && migrateSceneNext != scene) {
        SLOGW("CreateRemoteSessionProxy error, scene: %{public}s", scene.c_str());
        return;
    }
    std::lock_guard lockGuard(migrateServerMapLock_);
    auto proxyKey = std::make_pair(networkId, scene);
    if (proxyMap_.find(proxyKey) != proxyMap_.end()) {
        SLOGW("CreateRemoteSessionProxy error, proxy already exist for scene: %{public}s", scene.c_str());
        return;
    }
    if (!isSoftBusInited_.load()) {
        softBusDistributedDataMgr_->Init();
        isSoftBusInited_.store(true);
    }
    IncSoftBusRef();
    softBusDistributedDataMgr_->CreateProxy(proxy,  networkId, "AVSession");
    proxyMap_.insert({proxyKey, proxy});
}

void MigrateAVSessionManager::ReleaseRemoteSessionProxy(std::string &networkId, std::string scene)
{
    SLOGI("enter ReleaseRemoteSessionProxy networkId:%{public}s scene:%{public}s",
        SoftbusSessionUtils::AnonymizeDeviceId(networkId).c_str(), scene.c_str());
    if (networkId.c_str() == nullptr || networkId.empty()) {
        SLOGW("ReleaseRemoteSessionProxy error, invalid params");
        return;
    }
    if (scene.find(migrateSceneSuperLauncher) != 0 && migrateSceneNext != scene) {
        SLOGW("not ReleaseRemoteSessionProxy: scene: %{public}s", scene.c_str());
        return;
    }
    std::lock_guard lockGuard(migrateServerMapLock_);
    auto proxyKey = std::make_pair(networkId, scene);
    auto it = proxyMap_.find(proxyKey);
    if (it == proxyMap_.end()) {
        SLOGW("not find and return");
        return;
    }
    softBusDistributedDataMgr_->ReleaseProxy(it->second,  networkId);
    DecSoftBusRef();
    proxyMap_.erase(proxyKey);
}

void MigrateAVSessionManager::IncSoftBusRef()
{
    int32_t expected = 0;
    if (refs_.compare_exchange_strong(expected, 1)) {
        softBusDistributedDataMgr_->InitSessionServer("AVSession");
    } else {
        refs_.fetch_add(1);
    }
}

// LCOV_EXCL_START
void MigrateAVSessionManager::DecSoftBusRef()
{
    refs_--;
    if (refs_ <= 0) {
        softBusDistributedDataMgr_->DestroySessionServer("AVSession");
        refs_ = 0;
    }
}
// LCOV_EXCL_STOP
} // namespace OHOS::AVSession