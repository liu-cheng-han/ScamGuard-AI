# 防詐守門員 ScamGuard AI

> 結合心理話術拆解與家庭聯防之多模態即時防詐系統
> **2027 Coding 101 全國軟體創作競賽｜初賽作品**
> 隊伍：Securify 團隊｜指導教授：曹祥雲 副教授

## 專案簡介

ScamGuard AI 是一套寄生於 LINE 的零摩擦防詐系統：長輩只需在 LINE 內傳送可疑文字，系統完成 165 黑名單、WHOIS 網域年齡與 Gemini 話術分析，以紅／黃／綠燈回覆風險卡片，並於高風險時同步推播至家屬端儀表板。

## 三層微服務架構

```
長輩端 LINE Bot ──HTTPS Webhook──▶ FastAPI 簽章驗證與非同步接入
                                        │
                                        ▼
                                 個資去識別化遮罩
                                        │
                                        ▼
                         165 黑名單 / WHOIS / Gemini 查核
                                        │
                                        ▼
                          Flex 警報卡片＋紅燈家屬通知
```

## LINE Webhook 設定

1. 在 LINE Developers Console 的 Messaging API 頁面，將 Webhook URL 設為 `https://<你的-render-服務網域>/webhook`。
2. 開啟 **Use webhook**。
3. Render 環境變數需設定：
   - `LINE_CHANNEL_ACCESS_TOKEN`
   - `LINE_CHANNEL_SECRET`
   - `GEMINI_API_KEY`
4. 請勿將任何金鑰提交到 GitHub。程式會用 `LINE_CHANNEL_SECRET` 驗證 `X-Line-Signature`；缺少 secret 或簽章不正確時會回覆 HTTP 401。
5. Webhook 支援文字與圖片訊息。圖片透過 LINE Content API 下載，限制 10 MB，僅接受 JPEG、PNG、WebP，並交由 Gemini 多模態分析；貼圖、影片等其他非文字事件會略過。

LINE 會以 `events` 陣列傳送事件，因此同一個 webhook request 可能包含多筆事件，也可能是空陣列（連線確認）。本服務會逐筆排入背景工作。

## 本機啟動

```bash
pip install -r requirements.txt
cp .env.example .env
# 在 .env 填入 LINE_CHANNEL_SECRET、LINE_CHANNEL_ACCESS_TOKEN、GEMINI_API_KEY
uvicorn app.main:app --reload --port 8000
```

## 測試 Webhook

正式 LINE Webhook 會自行帶上有效的 `X-Line-Signature`。本機若要手動測試，需以相同的原始 JSON bytes 和 `LINE_CHANNEL_SECRET` 計算 Base64 HMAC-SHA256 簽章，再放入 header；不可直接使用假簽章。

範例事件格式（以下 reply token 僅為示意）：

```json
{
  "destination": "Uxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
  "events": [
    {
      "type": "message",
      "message": {
        "type": "text",
        "id": "123456789",
        "text": "您的帳戶即將凍結，請提供 OTP 驗證碼"
      },
      "replyToken": "REPLACE_WITH_REAL_REPLY_TOKEN",
      "source": {
        "type": "group",
        "groupId": "REPLACE_WITH_GROUP_ID",
        "userId": "Uxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
      },
      "timestamp": 1700000000000,
      "mode": "active"
    }
  ]
}
```

查看家屬端警報：

```bash
curl https://<你的-render-服務網域>/dashboard/alerts
```

## 執行測試

```bash
pytest -v
flake8 app tests --max-line-length=120
```

## 專案結構

```
ScamGuard-AI/
├── app/
│   ├── main.py
│   ├── risk_engine.py
│   ├── blacklist.py
│   ├── url_utils.py
│   ├── privacy_mask.py
│   ├── gemini_client.py
│   ├── line_reply.py
│   └── dashboard_feed.py
├── tests/
│   ├── test_risk_engine.py
│   └── test_webhook.py
├── .github/workflows/ci.yml
├── requirements.txt
└── .env.example
```

## 官方資料來源\n\n- [警政署 165 遭停止解析涉詐網站資料集（ID 176455）](https://data.gov.tw/dataset/176455)\n- [數發部網路詐騙通報查詢網](https://fraudbuster.digiat.org.tw/accessibility/index)（提供民眾查詢與通報；目前未將其網站表單當作未經授權的 API）\n\n## 資安提醒

- Webhook 先驗證 LINE 簽章，再解析事件與排入背景工作。
- 個資遮罩後才送交 Gemini 分析。
- 安全轉址使用 HTTPS/TLS 驗證與 timeout；正式環境仍應搭配網路層 egress/SSRF 防護。
- 家庭守護圈採群組明確啟用；紅燈警報寫入 PostgreSQL（正式環境）並透過 LINE Push API 推播。SQLite 僅供本機測試，Render 正式環境請設定持久化 PostgreSQL。儀表板以 DASHBOARD_ACCESS_TOKEN 保護。
