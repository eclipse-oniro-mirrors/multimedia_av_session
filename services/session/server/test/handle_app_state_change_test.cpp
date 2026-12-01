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
#include "av_router.h"
#include "avsession_errors.h"
#include "avsession_info.h"
#include "migrate_avsession_server.h"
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
static char g_testAnotherBundleName[] = "testAnother.ohos.avsession";
static char g_testAnotherAbilityName[] = "testAnother.ability";
static char g_testCacheAbilityName[] = "testCache.ability";
static std::shared_ptr<AVSessionService> g_AVSessionService {nullptr};
static std::shared_ptr<MigrateAVSessionServer> g_MigrateAVSessionServer {nullptr};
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
    SLOGI("HandleAppStateChangeTest SetUpTestCase begin");
    g_MigrateAVSessionServer = std::make_shared<MigrateAVSessionServer>();
    g_AVSessionService = std::make_shared<AVSessionService>(OHOS::AVSESSION_SERVICE_ID, true);
    SLOGI("HandleAppStateChangeTest service constructed, ptr=%{public}d", g_AVSessionService != nullptr);
    OHOS::AppExecFwk::ElementName elementName;
    elementName.SetBundleName(g_testAnotherBundleName);
    elementName.SetAbilityName(g_testAnotherAbilityName);
    g_AVSessionItem = g_AVSessionService->CreateSessionInner(g_testSessionTag,
        AVSession::SESSION_TYPE_AUDIO, false, elementName);
    SLOGI("HandleAppStateChangeTest session result, ptr=%{public}d", g_AVSessionItem != nullptr);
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
 * @tc.name  : AVRouter_GetCastSessionId_Default001
 * @tc.number: AVRouter_GetCastSessionId_Default001
 * @tc.desc  : GetCastSessionId returns empty string when no casting session is cached.
 */
static HWTEST(HandleAppStateChangeTest, AVRouter_GetCastSessionId_Default001, TestSize.Level0)
{
    ASSERT_NE(g_AVSessionService, nullptr);
    ASSERT_NE(g_AVSessionItem, nullptr);
    EXPECT_TRUE(AVRouter::GetInstance().GetCastSessionId(g_AVSessionItem->GetUserId()).empty());
}

/**
 * @tc.name  : AVRouter_CastSessionIdCache_SetGet001
 * @tc.number: AVRouter_CastSessionIdCache_SetGet001
 * @tc.desc  : SetCastSessionId stores the casting session id (a later casting overwrites it,
 *             empty string resets it) and GetCastSessionId reads it back.
 */
static HWTEST(HandleAppStateChangeTest, AVRouter_CastSessionIdCache_SetGet001, TestSize.Level0)
{
    ASSERT_NE(g_AVSessionService, nullptr);
    ASSERT_NE(g_AVSessionItem, nullptr);
    int32_t userId = g_AVSessionItem->GetUserId();
    OHOS::AppExecFwk::ElementName elementName;
    elementName.SetBundleName(g_testAnotherBundleName);
    elementName.SetAbilityName(g_testCacheAbilityName);
    OHOS::sptr<AVSessionItem> otherItem = g_AVSessionService->CreateSessionInner(g_testSessionTag,
        AVSession::SESSION_TYPE_AUDIO, false, elementName);
    ASSERT_NE(otherItem, nullptr);

    AVRouter::GetInstance().SetCastSessionId(userId, g_AVSessionItem->GetSessionId());
    EXPECT_EQ(AVRouter::GetInstance().GetCastSessionId(userId), g_AVSessionItem->GetSessionId());
    // a later casting session overwrites the cache
    AVRouter::GetInstance().SetCastSessionId(userId, otherItem->GetSessionId());
    EXPECT_EQ(AVRouter::GetInstance().GetCastSessionId(userId), otherItem->GetSessionId());
    // unregister resets the cache
    AVRouter::GetInstance().SetCastSessionId(userId, "");
    EXPECT_TRUE(AVRouter::GetInstance().GetCastSessionId(userId).empty());

    g_AVSessionService->HandleSessionRelease(otherItem->GetSessionId());
    otherItem->Destroy();
}

/**
 * @tc.name  : HandleAppStateChange_StaleCache001
 * @tc.number: HandleAppStateChange_StaleCache001
 * @tc.desc  : HandleAppStateChange is safe when the cached cast session id belongs to a
 *             destroyed session: GetSessionById finds nothing, no adjust zone update happens.
 */
static HWTEST(HandleAppStateChangeTest, StaleCache001, TestSize.Level0)
{
    ASSERT_NE(g_AVSessionService, nullptr);
    ASSERT_NE(g_AVSessionItem, nullptr);
    int32_t userId = g_AVSessionItem->GetUserId();
    OHOS::AppExecFwk::ElementName elementName;
    elementName.SetBundleName(g_testAnotherBundleName);
    elementName.SetAbilityName(g_testCacheAbilityName);
    OHOS::sptr<AVSessionItem> otherItem = g_AVSessionService->CreateSessionInner(g_testSessionTag,
        AVSession::SESSION_TYPE_AUDIO, false, elementName);
    ASSERT_NE(otherItem, nullptr);

    int32_t otherUid = otherItem->GetUid();
    AVRouter::GetInstance().SetCastSessionId(userId, otherItem->GetSessionId());
    g_AVSessionService->HandleSessionRelease(otherItem->GetSessionId());
    otherItem->Destroy();
    // stale session id stays cached; the container lookup misses so the state change stays safe
    g_AVSessionService->HandleAppStateChange(otherUid,
        static_cast<int>(AppExecFwk::ApplicationState::APP_STATE_FOREGROUND));
    EXPECT_EQ(g_AVSessionItem->GetCastVolumeZoneId(), 0);
    AVRouter::GetInstance().SetCastSessionId(userId, "");
}

/**
 * @tc.name  : HandleAppStateChange_CachedNotConnected001
 * @tc.number: HandleAppStateChange_CachedNotConnected001
 * @tc.desc  : HandleAppStateChange is safe when the cached cast session id matches the uid but
 *             the cast volume zone is not registered: no adjust zone update happens.
 */
static HWTEST(HandleAppStateChangeTest, CachedNotConnected001, TestSize.Level0)
{
    ASSERT_NE(g_AVSessionService, nullptr);
    ASSERT_NE(g_AVSessionItem, nullptr);
    int32_t userId = g_AVSessionItem->GetUserId();
    int32_t uid = g_AVSessionItem->GetUid();
    AVRouter::GetInstance().SetCastSessionId(userId, g_AVSessionItem->GetSessionId());
    g_AVSessionService->HandleAppStateChange(uid,
        static_cast<int>(AppExecFwk::ApplicationState::APP_STATE_FOREGROUND));
    g_AVSessionService->HandleAppStateChange(uid,
        static_cast<int>(AppExecFwk::ApplicationState::APP_STATE_BACKGROUND));
    EXPECT_EQ(g_AVSessionItem->GetCastVolumeZoneId(), 0);
    AVRouter::GetInstance().SetCastSessionId(userId, "");
}

} // namespace AVSession
} // namespace OHOS
