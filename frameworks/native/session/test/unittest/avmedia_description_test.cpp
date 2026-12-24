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

#include <gtest/gtest.h>

#include "avmedia_description.h"
#include "avsession_log.h"
#include "avsession_manager.h"
#include "av_session.h"
#include "avsession_errors.h"
#include "avsession_pixel_map.h"
#include "message_parcel.h"

using namespace testing::ext;
using namespace OHOS::AVSession;

namespace OHOS {
namespace AVSession {
static AVMediaDescription g_mediaDescriptionCloneTest;
static AVMediaDescription g_mediaDescription;
static OHOS::Parcel g_parcel;

namespace {
void WriteMediaDescriptionForUnmarshalling(OHOS::MessageParcel& parcel, int32_t iconSize)
{
    parcel.WriteString("mediaId");
    parcel.WriteString("title");
    parcel.WriteString("subtitle");
    parcel.WriteString("description");
    parcel.WriteString("iconUri");
    parcel.WriteString("mediaType");
    parcel.WriteInt32(0);
    parcel.WriteString("albumTitle");
    parcel.WriteString("albumCoverUri");
    parcel.WriteString("lyricContent");
    parcel.WriteString("lyricUri");
    parcel.WriteString("artist");
    parcel.WriteString("mediaUri");
    parcel.WriteInt32(0);
    parcel.WriteInt64(0);
    parcel.WriteInt64(0);
    parcel.WriteInt32(0);
    parcel.WriteInt32(0);
    parcel.WriteInt32(0);
    parcel.WriteString("appName");
    parcel.WriteString("launchClientData");
    std::shared_ptr<AAFwk::WantParams> extras;
    parcel.WriteParcelable(extras.get());
    parcel.WriteString("drmScheme");
    parcel.WriteInt64(0);
    parcel.WriteBool(false);
    parcel.WriteBool(false);
    parcel.WriteInt32(iconSize);
}
}

class AVMediaDescriptionTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
};

void AVMediaDescriptionTest::SetUpTestCase()
{
}

void AVMediaDescriptionTest::TearDownTestCase()
{
}

void AVMediaDescriptionTest::SetUp()
{
    g_mediaDescription.Reset();
    g_mediaDescription.SetMediaId("123");
    g_mediaDescription.SetTitle("Title");
    g_mediaDescription.SetSubtitle("Subtitle");
    g_mediaDescription.SetDescription("This is music description");
    g_mediaDescription.SetIcon(nullptr);
    g_mediaDescription.SetIconUri("xxxxx");
    g_mediaDescription.SetExtras(nullptr);
    g_mediaDescription.SetMediaUri("Media url");
}

void AVMediaDescriptionTest::TearDown()
{
}

/**
* @tc.name: SetAVMediaDescription001
* @tc.desc: Set av media description
* @tc.type: FUNC
* @tc.require: I6RJST
*/
HWTEST_F(AVMediaDescriptionTest, SetAVmediaDescription001, TestSize.Level0)
{
    SLOGI("SetAVMediaDescription001 Begin");
    AVMediaDescription mediaDescription;
    mediaDescription.Reset();
    mediaDescription.SetMediaId("123");
    mediaDescription.SetTitle("Title");
    mediaDescription.SetSubtitle("Subtitle");
    mediaDescription.SetDescription("This is music description");
    mediaDescription.SetIcon(nullptr);
    mediaDescription.SetIconUri("xxxxx");
    mediaDescription.SetExtras(nullptr);
    mediaDescription.SetMediaUri("Media url");

    EXPECT_EQ("123", mediaDescription.GetMediaId());
    EXPECT_EQ("Title", mediaDescription.GetTitle());
    EXPECT_EQ("Subtitle", mediaDescription.GetSubtitle());
    EXPECT_EQ("This is music description", mediaDescription.GetDescription());
    EXPECT_EQ(nullptr, mediaDescription.GetIcon());
    EXPECT_EQ("xxxxx", mediaDescription.GetIconUri());
    EXPECT_EQ(nullptr, mediaDescription.GetExtras());
    EXPECT_EQ("Media url", mediaDescription.GetMediaUri());

    SLOGI("SetAVMediaDescription001 End");
}

/**
* @tc.name: IsAVmediaDescriptionValid001
* @tc.desc: Check is av media description valid
* @tc.type: FUNC
* @tc.require: I6RJST
*/
HWTEST_F(AVMediaDescriptionTest, IsAVmediaDescriptionValid001, TestSize.Level0)
{
    SLOGI("IsAVmediaDescriptionValid001 Begin");
    AVMediaDescription mediaDescription;
    mediaDescription.Reset();
    mediaDescription.SetMediaId("123");
    bool ret = mediaDescription.IsValid();
    EXPECT_EQ(ret, true);
    SLOGI("IsAVmediaDescriptionValid001 End");
}

/**
* @tc.name: IsAVmediaDescriptionValid002
* @tc.desc: Check is av media description valid
* @tc.type: FUNC
* @tc.require: I6RJST
*/
HWTEST_F(AVMediaDescriptionTest, IsAVmediaDescriptionValid002, TestSize.Level0)
{
    SLOGI("IsAVmediaDescriptionValid002 Begin");
    AVMediaDescription mediaDescription;
    mediaDescription.Reset();
    bool ret = mediaDescription.IsValid();
    EXPECT_EQ(ret, false);
    SLOGI("IsAVmediaDescriptionValid002 End");
}

/**
 * @tc.name: AVmediaDescriptionMarshalling001
 * @tc.desc: mediaDescription marshalling test
 * @tc.type: FUNC
 * @tc.require:I6RJST
 */
HWTEST_F(AVMediaDescriptionTest, AVmediaDescriptionMarshalling001, TestSize.Level0)
{
    SLOGI("AVmediaDescriptionMarshalling001 Begin");
    OHOS::Parcel& parcel = g_parcel;
    auto ret = g_mediaDescription.Marshalling(parcel);
    EXPECT_EQ(ret, true);
    SLOGI("AVmediaDescriptionMarshalling001 End");
}

/**
 * @tc.name: AVmediaDescriptionUnmarshalling001
 * @tc.desc: mediaDescription unmarshalling test
 * @tc.type: FUNC
 * @tc.require:I6RJST
 */
HWTEST_F(AVMediaDescriptionTest, AVmediaDescriptionUnmarshalling001, TestSize.Level0)
{
    SLOGI("AVmediaDescriptionUnmarshalling001 Begin");
    OHOS::Parcel& parcel = g_parcel;
    auto unmarshallingPtr = g_mediaDescription.Unmarshalling(parcel);
    EXPECT_NE(unmarshallingPtr, nullptr);
    SLOGI("AVmediaDescriptionUnmarshalling001 End");
}

/**
 * @tc.name: AVmediaDescriptionMarshalling002
 * @tc.desc: mediaDescription marshalling with icon exceeding limit
 * @tc.type: FUNC
 */
HWTEST_F(AVMediaDescriptionTest, AVmediaDescriptionMarshalling002, TestSize.Level0)
{
    SLOGI("AVmediaDescriptionMarshalling002 Begin");
    OHOS::MessageParcel parcel;
    auto pixelMap = std::make_shared<AVSessionPixelMap>();
    std::vector<uint8_t> bigBuffer(AVMediaDescription::MAX_ICON_SIZE + 1, 0x01);
    pixelMap->SetInnerImgBuffer(bigBuffer);
    AVMediaDescription mediaDescription;
    mediaDescription.SetIcon(pixelMap);
    auto ret = mediaDescription.Marshalling(parcel);
    EXPECT_EQ(ret, true);
    parcel.RewindRead(0);
    std::unique_ptr<AVMediaDescription> unmarshallingPtr(AVMediaDescription::Unmarshalling(parcel));
    ASSERT_NE(unmarshallingPtr, nullptr);
    EXPECT_EQ(unmarshallingPtr->GetIcon(), nullptr);
    SLOGI("AVmediaDescriptionMarshalling002 End");
}

/**
 * @tc.name: AVmediaDescriptionMarshalling003
 * @tc.desc: icon within limit is preserved after marshalling and unmarshalling
 * @tc.type: FUNC
 */
HWTEST_F(AVMediaDescriptionTest, AVmediaDescriptionMarshalling003, TestSize.Level0)
{
    SLOGI("AVmediaDescriptionMarshalling003 Begin");
    OHOS::MessageParcel parcel;
    auto pixelMap = std::make_shared<AVSessionPixelMap>();
    std::vector<uint8_t> iconBuffer = {0x01, 0x02, 0x03, 0x04};
    pixelMap->SetInnerImgBuffer(iconBuffer);
    AVMediaDescription mediaDescription;
    mediaDescription.SetIcon(pixelMap);
    EXPECT_TRUE(mediaDescription.Marshalling(parcel));
    parcel.RewindRead(0);
    std::unique_ptr<AVMediaDescription> unmarshallingPtr(AVMediaDescription::Unmarshalling(parcel));
    ASSERT_NE(unmarshallingPtr, nullptr);
    auto icon = unmarshallingPtr->GetIcon();
    ASSERT_NE(icon, nullptr);
    EXPECT_EQ(icon->GetInnerImgBuffer(), iconBuffer);
    SLOGI("AVmediaDescriptionMarshalling003 End");
}

/**
 * @tc.name: AVmediaDescriptionUnmarshalling002
 * @tc.desc: unmarshalling with icon size exceeding limit returns nullptr
 * @tc.type: FUNC
 */
HWTEST_F(AVMediaDescriptionTest, AVmediaDescriptionUnmarshalling002, TestSize.Level0)
{
    SLOGI("AVmediaDescriptionUnmarshalling002 Begin");
    OHOS::MessageParcel parcel;
    WriteMediaDescriptionForUnmarshalling(parcel, AVMediaDescription::MAX_ICON_SIZE + 1);
    std::unique_ptr<AVMediaDescription> unmarshallingPtr(AVMediaDescription::Unmarshalling(parcel));
    EXPECT_EQ(unmarshallingPtr, nullptr);
    SLOGI("AVmediaDescriptionUnmarshalling002 End");
}
} // namespace AVSession
} // namespace OHOS
