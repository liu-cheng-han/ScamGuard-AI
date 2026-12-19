# 防詐守門員 ScamGuard AI

結合 LINE 文字／圖片辨識、網址查核與家庭群組聯防的防詐系統。

## 功能

- LINE Webhook HMAC 簽章驗證。
- 文字訊息及圖片訊息分析；圖片僅接受 JPEG、PNG、WebP，大小上限 10 MB。
- Gemini 多模態分析、規則評分及模型失敗降級。
- URL 擷取、受限轉址、WHOIS 網域註冊年齡查詢。
- 個資遮罩：台灣手機、電子郵件、台灣身分證格式及 12–16 位數字帳號樣式。
- 165 官方停止解析涉詐網域清單同步工具。
- LINE 家庭群組明確啟用／停用、紅燈推播及持久化警報。
- React 家庭守護圈儀表板，使用 Bearer token 保護警報 API。

## LINE Webhook 部署

1. LINE Developers Console 的 Messaging API Webhook URL 設為 `https://<Render 網域>/webhook`。
2. 開啟 Use webhook，並確認 LINE Channel Secret 與 Channel Access Token 正確。
3. Render Web Service 環境變數：
   - `LINE_CHANNEL_ACCESS_TOKEN`
   - `LINE_CHANNEL_SECRET`
   - `GEMINI_API_KEY`
   - `PUBLIC_BASE_URL`：可填入服務 HTTPS 公開網址，Bot 啟用群組時會附上儀表板網址。
   - `DATABASE_URL`：正式環境請設定 Render PostgreSQL 連線字串。
   - 可選 `GEMINI_MODEL`、`GEMINI_FALLBACK_MODEL`。
4. 不要將金鑰提交至 GitHub。

## 家庭守護圈使用方式

1. 將 LINE Bot 邀請加入家庭群組。
2. Bot 加入時會說明用途，預設不會啟用警報。
3. 群組成員確認同意後，在群組輸入「啟用守護圈」。
4. 停用時輸入「關閉守護圈」；Bot 收到 LINE leave 事件也會自動停用該群組。
5. 只有已啟用的群組會收到紅燈警報；警報摘要會寫入資料庫。
6. 開啟 Bot 回覆的儀表板網址，輸入該群組專屬存取碼查看警報。每個群組的存取碼獨立；重新啟用會輪替存取碼，停用群組會撤銷存取權。

注意：LINE 群組訊息會被分享給該群組所有成員。啟用前請先取得群組成員共識。儀表板存取碼會回覆在群組內，因此群組成員都能查看該群組警報，請勿轉傳群組外。

## 165 官方資料同步

資料來源為警政署政府資料開放平台「165反詐騙諮詢專線_遭停止解析涉詐網站」（資料集 ID 176455），採政府資料開放授權條款第 1 版。資料集頁面標示每月更新，實際資料以官方發布為準。

- 資料集： https://data.gov.tw/dataset/176455
- 執行同步： `python -m app.sync_165`
- 程式會先讀取官方資料集 metadata，再動態解析 CSV 資源網址；只有成功解析出非空網域清單後才會更新資料庫。
- 建議在 Render 建立每日 Cron Job，命令為 `python -m app.sync_165`。
- 若官方 metadata API 變更，可透過 `165_DATASET_METADATA_URL` 指定 metadata URL，或透過 `165_BLACKLIST_SOURCE_URL` 指定 HTTPS 的政府 CSV 資源 URL。

目前未將數發部「網路詐騙通報查詢網」的民眾查詢表單當成未授權 API 使用。

## 資料庫

- 正式環境：PostgreSQL，透過 `DATABASE_URL` 設定。家庭群組啟用狀態、警報及黑名單均可持久保存。
- 本機開發：未設定 `DATABASE_URL` 時使用 SQLite。Render 容器本機檔案不保證跨部署保存，因此正式環境不可依賴 SQLite。

## 本機啟動

```bash
pip install -r requirements.txt
cp .env.example .env
# 填入必要金鑰與 DATABASE_URL（本機可先留空）
uvicorn app.main:app --reload --port 8000
```

## 測試與評估

```bash
pytest -v
flake8 app tests --max-line-length=120
python -m app.evaluate_dataset
```

Repository 內含 100 筆合成診斷資料，用於確認評估流程與找出規則弱點；它不是 100 筆真實使用者資料，也不能代表正式召回率或誤判率。評估輸出的延遲只計算本機風險評分函式，不包含 Gemini、LINE、WHOIS 與網路耗時。正式指標仍需由團隊人工標註、去識別化的真實測試集及正式部署量測。

## 主要路由

- `GET /`：服務健康狀態。
- `GET /health/ready`：就緒狀態。
- `POST /webhook`：LINE Webhook。
- `GET /dashboard`：React 家庭守護圈儀表板。
- `GET /dashboard/alerts`：需 `Authorization: Bearer <該群組專屬存取碼>`。

## 資安限制

- 個資遮罩是降低風險的措施，無法保證識別所有個資格式。
- URL 轉址檢查為基本 SSRF 防護；正式環境仍應搭配網路層 egress 限制。
- WHOIS 資料缺失不代表網站安全。
- AI 分析結果僅供參考，不應單獨作為是否匯款或提供資料的依據。
- 100 筆測試集的實際召回率、誤判率與端到端延遲仍需標註資料及正式部署測試，不應預先宣稱達標。
