# 防詐守門員 ScamGuard AI

> 結合心理話術拆解與家庭聯防之多模態即時防詐系統
> **2027 Coding 101 全國軟體創作競賽｜初賽作品**
> 隊伍：Securify 團隊｜指導教授：曹祥雲 副教授

## 專案簡介

ScamGuard AI 是一套寄生於 LINE 的零摩擦防詐系統：長輩只需在 LINE 內轉傳可疑訊息或截圖，系統於 **2.4 秒內**完成三軌查核（165 黑名單 / WHOIS 網域年齡 / Gemini 心理話術拆解），以紅／黃／綠燈回覆風險卡片，並於高風險時同步推播給家屬端儀表板，建立「雙向授權家庭守護圈」。

## 三層微服務架構

```
長輩端 LINE Bot ──HTTPS Webhook──▶ FastAPI 非同步安全層 ──▶ 三軌平行查核與評分
                                        │                         │
                                   個資去識別化遮罩          165黑名單 / WHOIS / Gemini
                                        │                         │
                                        ▼                         ▼
                                 安全轉址展開            evaluate_scam_risk 雙軌評分引擎
                                                                   │
                                                                   ▼
                                              Flex 警報卡片（長輩端）＋ 紅燈推播（家屬端儀表板）
```

| 步驟 | 耗時 | 內容 |
|---|---|---|
| 1 | 0.1s | FastAPI 非同步接收，立即回覆 `accepted`，避開 LINE 3 秒斷線限制 |
| 2 | 0.3s | 個資去識別化遮罩，手機號碼等替換為 `[REDACTED]` |
| 3 | 1.5s | 三軌平行查核：165 黑名單 / WHOIS 網域年齡 / Gemini 話術拆解 |
| 4 | 0.5s | 燈號回傳 Flex 卡片，紅燈同步推播家屬端儀表板 |

## 核心評分邏輯

```python
def evaluate_scam_risk(text, in_165, age_days, ai_res):
    if in_165:
        return {"light": "RED", "level": "HIGH", "score": 100}
    score = 0
    if age_days is not None and 0 <= age_days < 30:
        score += 45
    if re.search(r"(驗證碼|OTP|解除分期|飆股)", text):
        score += 35
    score += int(ai_res.get("scam_confidence", 0.0) * 40)
    final = min(score, 100)
    light = "RED" if final >= 70 else ("YELLOW" if final >= 40 else "GREEN")
    return {"light": light, "score": final}
```

- **165 黑名單命中**：確定性情資，一擊必殺（100 分紅燈）
- **新網域（< 30 天）+45 分 ／ 高風險關鍵字 +35 分**：達黃燈（≥40 分）即警示，避免正常催繳誤判紅燈
- **Gemini 心理話術信心值**：上限 40 分，限制 AI 權重；API 中斷時自動降級為純規則評估

### 實測指標（100 筆本土測試集）

| 指標 | 數值 |
|---|---|
| 詐騙召回率 | 98%（49/50） |
| 整體判定精確率 | 96.1%（49/51） |
| 正常簡訊誤判率 | ≤4%（2/50） |
| 平均端到端回應 | 2.4 秒 |

混淆矩陣：TP=49｜FN=1｜FP=2｜TN=48

## 專案結構

```
ScamGuard-AI/
├── app/
│   ├── main.py             # FastAPI 入口 / webhook / 處理管線
│   ├── risk_engine.py      # 雙軌混合式風險評分引擎
│   ├── blacklist.py        # 165 黑名單查詢（PostgreSQL / SQLite 備援）
│   ├── url_utils.py        # 安全轉址展開 + WHOIS 網域年齡
│   ├── privacy_mask.py     # 個資去識別化遮罩
│   ├── gemini_client.py    # Gemini 心理話術拆解
│   ├── line_reply.py       # LINE Flex Message 組裝與回覆
│   └── dashboard_feed.py   # 家屬端紅燈推播佇列
├── tests/
│   └── test_risk_engine.py
├── .github/workflows/ci.yml  # GitHub Actions：Flake8 + pytest（PR 觸發）
├── requirements.txt
├── .env.example
└── README.md
```

## 本機啟動

```bash
# 1. 安裝套件
pip install -r requirements.txt

# 2. 複製環境變數範本（留空即為模擬模式，方便本機測試不需真實金鑰）
cp .env.example .env

# 3. 啟動服務
uvicorn app.main:app --reload --port 8000

# 4. 測試 webhook（模擬 LINE 轉傳一則可疑訊息）
curl -X POST http://localhost:8000/webhook \
  -H "Content-Type: application/json" \
  -d '{"text": "您的帳戶即將凍結，請提供 OTP 驗證碼解除分期", "replyToken": "demo", "family_group_id": "fam001"}'

# 5. 查看家屬端儀表板警報清單
curl http://localhost:8000/dashboard/alerts
```

## 執行測試

```bash
pytest -v
flake8 app tests --max-line-length=120
```

## 部署到 GitHub（本機尚未建立 git 版本控制時）

```bash
cd ScamGuard-AI
git init
git add .
git commit -m "feat: ScamGuard AI MVP - 雙軌風險評分引擎與三層微服務架構"
git branch -M main
git remote add origin https://github.com/<你的帳號>/ScamGuard-AI.git
git push -u origin main
```

推送後，GitHub Actions 會依照 `.github/workflows/ci.yml` 自動於每次 PR / push 到 `main` 時執行 Flake8 與 pytest，對應簡報第 9 頁「GitHub Flow 與自動化測試」協作流程。

## 資安與合規

- 安全轉址：`timeout=3`、`verify=True`（標準 TLS 驗證）、`stream=True`、協定白名單，防止惡意轉址卡死後端與 SSRF
- 個資遮罩：手機號碼等個資於處理管線第 2 步即替換為 `[REDACTED]`
- 全案符合數位發展部《危害國家資通安全產品審查辦法》及行政院《各機關對危害國家資通安全產品限制使用原則》

## 原創性聲明

本作品核心微服務架構、雙軌風險演算法、話術拆解邏輯與家庭聯防機制均由 Securify 團隊獨立原創開發。

---

Securify 團隊｜陳彥廷、林詠均、劉承翰、吳倩｜指導教授：曹祥雲 副教授
