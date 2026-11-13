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
#include "avsession_errors.h"
#include "avsession_info.h"
#include "avsession_item.h"
#include "avsession_log.h"
#include "avsession_service.h"
#include "int_wrapper.h"
#include "system_ability_definition.h"

using namespace testing::ext;
using namespace OHOS::AVSession;

namespace OHOS {
namespace AVSession {

static char g_testSessionTag[] = "test";
static char g_testAnotherBundleName[] = "testAppState.ohos.avsession";
static char g_testAnotherAbilityName[] = "testAppState.ability";
static char g_testCacheAbilityName[] = "testCache.ability";
static std::shared_ptr<AVSessionService> g_AVSessionService {nullptr};
static OHOS::sptr<AVSessionItem> g_AVSessionItem {nullptr};

class HandleAppStateChangeTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();
};

void HandleAppStateChangeTest::SetUpTestCase()
{
    SLOGI("HandleAppStateChangeTest SetUpTestCase");
    g_AVSessionService = std::make_shared<AVSessionService>(OHOS::AVSESSION_SERVICE_ID, true);
    OHOS::AppExecFwk::ElementName elementName;
    elementName.SetBundleName(g_testAnotherBundleName);
    elementName.SetAbilityName(g_testAnotherAbilityName);
    g_AVSessionItem = g_AVSessionService->CreateSessionInner(g_testSessionTag,
        AVSession::SESSION_TYPE_AUDIO, false, elementName);
}

void HandleAppStateChangeTest::TearDownTestCase()
{
    SLOGI("HandleAppStateChangeTest TearDownTestCase");
    if (g_AVSessionItem != nullptr) {
        g_AVSessionService->HandleSessionRelease(g_AVSessionItem->GetSessionId());
        g_AVSessionItem->Destroy();
        g_AVSessionItem = nullptr;
    }
}

void HandleAppStateChangeTest::SetUp()
{}

void HandleAppStateChangeTest::TearDown()
{}

/**
 * @tc.name  : HandleAppStateChange_Foreground_WithoutCast001
 * @tc.number: HandleAppStateChange_Foreground_WithoutCast001
 * @tc.desc  : HandleAppStateChange with foreground state is safe when no cast volume zone registered.
 */
static HWTEST(HandleAppStateChangeTest, Foreground_WithoutCast001, TestSize.Level0)
{
    ASSERT_NE(g_AVSessionService, nullptr);
    ASSERT_NE(g_AVSessionItem, nullptr);
    int32_t uid = g_AVSessionItem->GetUid();
    g_AVSessionService->HandleAppStateChange(uid,
        static_cast<int>(AppExecFwk::ApplicationState::APP_STATE_FOREGROUND));
    EXPECT_EQ(g_AVSessionItem->GetCastVolumeZoneId(), 0);
}

/**
 * @tc.name  : HandleAppStateChange_Background_WithoutCast001
 * @tc.number: HandleAppStateChange_Background_WithoutCast001
 * @tc.desc  : HandleAppStateChange with background state is safe when no cast volume zone registered.
 */
static HWTEST(HandleAppStateChangeTest, Background_WithoutCast001, TestSize.Level0)
{
    ASSERT_NE(g_AVSessionService, nullptr);
    ASSERT_NE(g_AVSessionItem, nullptr);
    int32_t uid = g_AVSessionItem->GetUid();
    g_AVSessionService->HandleAppStateChange(uid,
        static_cast<int>(AppExecFwk::ApplicationState::APP_STATE_BACKGROUND));
    EXPECT_EQ(g_AVSessionItem->GetCastVolumeZoneId(), 0);
}

/**
 * @tc.name  : HandleAppStateChange_GetCastVolumeZoneId_Default001
 * @tc.number: HandleAppStateChange_GetCastVolumeZoneId_Default001
 * @tc.desc  : GetCastVolumeZoneId returns 0 when volume proxy is not registered.
 */
static HWTEST(HandleAppStateChangeTest, GetCastVolumeZoneId_Default001, TestSize.Level0)
{
    ASSERT_NE(g_AVSessionItem, nullptr);
    EXPECT_EQ(g_AVSessionItem->GetCastVolumeZoneId(), 0);
}

/**
 * @tc.name  : HandleAppStateChange_NonTopSession_UnknownUid001
 * @tc.number: HandleAppStateChange_NonTopSession_UnknownUid001
 * @tc.desc  : HandleAppStateChange with an uid that is neither the TopSession nor a registered
 *             session only touches the TopSession-miss path: no cast session is found, no
 *             adjust zone update happens, and the default zone id stays 0.
 */
static HWTEST(HandleAppStateChangeTest, NonTopSession_UnknownUid001, TestSize.Level0)
{
    ASSERT_NE(g_AVSessionService, nullptr);
    ASSERT_NE(g_AVSessionItem, nullptr);
    int32_t unknownUid = g_AVSessionItem->GetUid() + 1000;
    g_AVSessionService->HandleAppStateChange(unknownUid,
        static_cast<int>(AppExecFwk::ApplicationState::APP_STATE_BACKGROUND));
    g_AVSessionService->HandleAppStateChange(unknownUid,
        static_cast<int>(AppExecFwk::ApplicationState::APP_STATE_FOREGROUND));
    EXPECT_EQ(g_AVSessionItem->GetCastVolumeZoneId(), 0);
}

/**
 * @tc.name  : SessionStack_GetCastSession_Default001
 * @tc.number: SessionStack_GetCastSession_Default001
 * @tc.desc  : GetCastSession returns nullptr when no cast volume zone is registered.
 */
static HWTEST(HandleAppStateChangeTest, SessionStack_GetCastSession_Default001, TestSize.Level0)
{
    ASSERT_NE(g_AVSessionService, nullptr);
    ASSERT_NE(g_AVSessionItem, nullptr);
    EXPECT_EQ(AVSessionService::GetUsersManager().GetContainerFromUser(
        g_AVSessionItem->GetUserId()).GetCastSession(), nullptr);
}

/**
 * @tc.name  : SessionStack_CastSessionCache_SetGet001
 * @tc.number: SessionStack_CastSessionCache_SetGet001
 * @tc.desc  : SetCastSession stores the casting session (a later registration overwrites it,
 *             nullptr resets it) and GetCastSession reads it back.
 */
static HWTEST(HandleAppStateChangeTest, SessionStack_CastSessionCache_SetGet001, TestSize.Level0)
{
    ASSERT_NE(g_AVSessionService, nullptr);
    ASSERT_NE(g_AVSessionItem, nullptr);
    SessionStack& container = AVSessionService::GetUsersManager().GetContainerFromUser(
        g_AVSessionItem->GetUserId());
    OHOS::AppExecFwk::ElementName elementName;
    elementName.SetBundleName(g_testAnotherBundleName);
    elementName.SetAbilityName(g_testCacheAbilityName);
    OHOS::sptr<AVSessionItem> otherItem = g_AVSessionService->CreateSessionInner(g_testSessionTag,
        AVSession::SESSION_TYPE_AUDIO, false, elementName);
    ASSERT_NE(otherItem, nullptr);

    container.SetCastSession(g_AVSessionItem);
    EXPECT_EQ(container.GetCastSession(), g_AVSessionItem);
    // a later casting session overwrites the cache
    container.SetCastSession(otherItem);
    EXPECT_EQ(container.GetCastSession(), otherItem);
    // unregister resets the cache
    container.SetCastSession(nullptr);
    EXPECT_EQ(container.GetCastSession(), nullptr);

    g_AVSessionService->HandleSessionRelease(otherItem->GetSessionId());
    otherItem->Destroy();
}

/**
 * @tc.name  : HandleAppStateChange_StaleCache001
 * @tc.number: HandleAppStateChange_StaleCache001
 * @tc.desc  : HandleAppStateChange is safe when the cached cast session was destroyed without
 *             unregistering: IsCastConnected fails, no adjust zone update happens.
 */
static HWTEST(HandleAppStateChangeTest, StaleCache001, TestSize.Level0)
{
    ASSERT_NE(g_AVSessionService, nullptr);
    ASSERT_NE(g_AVSessionItem, nullptr);
    SessionStack& container = AVSessionService::GetUsersManager().GetContainerFromUser(
        g_AVSessionItem->GetUserId());
    OHOS::AppExecFwk::ElementName elementName;
    elementName.SetBundleName(g_testAnotherBundleName);
    elementName.SetAbilityName(g_testCacheAbilityName);
    OHOS::sptr<AVSessionItem> otherItem = g_AVSessionService->CreateSessionInner(g_testSessionTag,
        AVSession::SESSION_TYPE_AUDIO, false, elementName);
    ASSERT_NE(otherItem, nullptr);

    int32_t otherUid = otherItem->GetUid();
    container.SetCastSession(otherItem);
    g_AVSessionService->HandleSessionRelease(otherItem->GetSessionId());
    otherItem->Destroy();
    // the destroyed session may stay cached (sptr keeps it alive); the state change must stay
    // safe because the cast link is not connected
    g_AVSessionService->HandleAppStateChange(otherUid,
        static_cast<int>(AppExecFwk::ApplicationState::APP_STATE_FOREGROUND));
    EXPECT_EQ(g_AVSessionItem->GetCastVolumeZoneId(), 0);
    container.SetCastSession(nullptr);
}

/**
 * @tc.name  : HandleAppStateChange_CachedNotConnected001
 * @tc.number: HandleAppStateChange_CachedNotConnected001
 * @tc.desc  : HandleAppStateChange is safe when the cached cast session matches the uid but
 *             the cast link is not connected: no adjust zone update happens.
 */
static HWTEST(HandleAppStateChangeTest, CachedNotConnected001, TestSize.Level0)
{
    ASSERT_NE(g_AVSessionService, nullptr);
    ASSERT_NE(g_AVSessionItem, nullptr);
    SessionStack& container = AVSessionService::GetUsersManager().GetContainerFromUser(
        g_AVSessionItem->GetUserId());
    int32_t uid = g_AVSessionItem->GetUid();
    container.SetCastSession(g_AVSessionItem);
    g_AVSessionService->HandleAppStateChange(uid,
        static_cast<int>(AppExecFwk::ApplicationState::APP_STATE_FOREGROUND));
    g_AVSessionService->HandleAppStateChange(uid,
        static_cast<int>(AppExecFwk::ApplicationState::APP_STATE_BACKGROUND));
    EXPECT_EQ(g_AVSessionItem->GetCastVolumeZoneId(), 0);
    container.SetCastSession(nullptr);
}

} // namespace AVSession
} // namespace OHOS
