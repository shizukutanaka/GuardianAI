# GuardianAI 機能地図（FEATURE-MAP）

この文書は、GuardianAI の全機能・入口・識別子・上限を現行コードから起こした地図である。
曖昧なバグ報告から該当箇所へ辿り着くためのもので、値は全て実測（コード・テストの実読）に基づく。
実機・実配備でしか測れないものは「未検証」と明記する。

- 製品バージョン: `guardian_ai/__init__.py` の `__version__` = `1.0.0-rc1`
- 入口は3つ: 対話 CLI（`src/main.py`）、Web ダッシュボード（`guardian_ai/webui.py`）、MCP サーバー（`guardian_ai/mcp_server.py`）
- 100% ローカル動作。外部送信は利用者が明示的に実行する `update` / `report` のみ（後述）。

## 1. 機能一覧

### 1.1 対話 CLI（`src/main.py`、プロンプト `guardianai@>`）

起動: `python src/main.py`（引数なし＝対話 REPL、引数あり＝ワンショット実行して終了）。
全体フラグ: `--lang <ja|en>`（言語指定）、各コマンドの `--json`（機械可読出力）、
`--version`/`-v`/`-V`（→ `version`）、`--help`/`-h`（→ `help`）。

| 入力 | 識別子（実装） | 備考 |
|---|---|---|
| 自由文リクエスト | `Router.analyze()` → `Executor.execute()` → `db.audit_log()` | 分類→第一原理の計画→決定論的実行→監査記録。結果は `show_result()` が表示 |
| `history [N]` | `show_history(conn, limit)` | 既定 N=10。チェーン破損時は警告を出してから表示 |
| `history --json [N]` | `main()` 内 | 既定 N=50。`chain_broken` / `truncated` / `total` を含む |
| `tasks` / `tasks --json` | `main()` 内 | 作業記録（`task_queue` + `tasks`）の最新20件 |
| `status` / `status --json` | `show_status(conn, executor)` | 版数・監査整合性・キュー統計。`--json` は `compliance.audit_integrity()` の結果＋版数 |
| `verify` / `verify --json` | `db.verify_audit_chain(conn)` | HMAC 監査チェーンの再検証 |
| `verify <file.db> [--json]` | `db.verify_backup_chain(fconn, conn)` | バックアップ DB のチェーンを現行 KMS の chain_state と照合 |
| `forged [--json]` | `db._forged_rows(conn)` | 署名が無効・未署名の作業記録行の一覧 |
| `export` / `export --json` | `db.export_audit(conn)` | 全監査＋作業記録を暗号化 `.enc` へ書き出し（後述の上限参照） |
| `backup` / `backup --json` | `db.backup_database(conn)` | DB 全体のスナップショットを `data_dir()/backups/` へ（VACUUM INTO） |
| `decrypt [--json] FILE` | `Encryption().decrypt()` + `db.verify_export_entries()` | `.enc` の復号と収録エントリの検証 |
| `license [FILE]` | `licensing.verify_license()` / `license_status()` | ライセンス状態表示・ファイル検証 |
| `version` | `guardian_ai.__version__` | `1.0.0-rc1` |
| `update` / `update --json` | `main()` 内（GitHub Releases 照会） | 製品唯一の外向き呼び出し（利用者起動・読み取りのみ）。`no_network` で遮断 |
| `diag` / `diag --json` | `main()` 内 | 版数・OS・Python・data_dir・直近クラッシュ（`crash.log` 末尾2,000字） |
| `doctor` / `doctor --json` | `compliance.doctor_checks(conn, executor)` | 環境自己点検8項目（下表） |
| `report [--json]` | `main()` 内 | diag＋クラッシュを詰めた GitHub Issue をブラウザで開く（自動送信しない）。`--json` は本文を出力 |
| `config` / `config lang <ja\|en>` / `config no_network <on\|off>` | `config_store.read_config()` / `_write_config()` | 設定を `data_dir()/config.json` に保存（ファイル権限 0o600） |
| `ui [ja\|en]` | `webui.serve()` | Web ダッシュボードを起動（1.2参照） |
| `mcp` | `guardian_ai.mcp_server.main()` | ワンショット専用（REPL 内では使わない）。DB 初期化より前に振り分け |
| `help` | `_CLI_STR[lang]["help"]` | コマンド一覧（ja/en） |
| `quit` / `exit` / `q` | `main()` 内 | 終了 |

起動時の関門: 監査チェーンが壊れている場合、対話時は確認（`y`/`yes`）が無いと書き込みを中止し、
ワンショット時は確認できないため実行自体を拒否する（fail-closed）。`verify` のワンショットだけは例外として通す。

`doctor` の8項目（`compliance.doctor_checks`）:
`cryptography` / `data_dir writable` / `database` / `chain tip` / `ollama` / `license` / `network` / `config`

### 1.2 Web ダッシュボード（`guardian_ai/webui.py`、関数 `serve()`）

到達方法: CLI で `ui [ja|en]`、または凍結 exe を引数なしで起動（自動で `ui` になる）。
`http://127.0.0.1:8765/?t=<セッショントークン>` がブラウザで開く（HOST=`127.0.0.1`、PORT=`8765`）。
トークンは起動ごとに `secrets.token_urlsafe(24)` で生成され、ブラウザは URL の `?t=` から受け取って
全 `/api/` 呼び出しに `X-Token` ヘッダで送る（`webui._Handler._authorized()` が照合）。
URL は `data_dir()/ui_url.txt` に保存され、二重起動時は既存ダッシュボードを開く。終了時に同ファイルは削除される。

画面要素（要素 id）:

| id | 役割 |
|---|---|
| `#lang` | 言語セレクタ（ja/en、`setLang()`） |
| `#health` | 健全性表示（`/api/status` をポーリング） |
| `#req` | リクエスト入力欄 |
| `#run` | 実行ボタン（`submit()`） |
| `#stages` | 処理段階の表示 |
| `#result` / `#result-head` | 結果表示 |
| `#tasks` | 作業記録の表示 |
| `#audit` | 監査履歴の表示 |
| `#toast` | 通知表示 |
| `#hint` | 入力ヒント |

アクションボタン（onclick 関数）: `doVerify()`（チェーン検証）/ `doExport()`（監査エクスポート）/
`doDecrypt()`（復号）/ `doUpdate()`（更新確認）/ `doDoctor()`（自己点検）/ `doReport()`（問題報告）/ `doBackup()`（バックアップ）

API（全てトークン必須。POST は localhost 以外の Origin を 403 で拒否し、本文上限 65,536 バイト＝超過は 413）:

| メソッド・パス | 実装 | 備考 |
|---|---|---|
| GET `/` / `/index.html` | `_Handler.do_GET` | ダッシュボード HTML |
| GET `/api/status` | `do_GET` | 健全性 |
| GET `/api/history?n=` | `do_GET` | 画面は `n=15` で取得 |
| GET `/api/tasks` | `do_GET` | 作業記録 |
| GET `/api/verify` | `do_GET` | チェーン検証 |
| GET `/api/forged` | `do_GET` | 偽造行 |
| GET `/api/doctor` | `do_GET` | `doctor_checks` と共通 |
| POST `/api/request` | `do_POST` | リクエスト処理（分類→実行→監査） |
| POST `/api/decrypt` | `_decrypt()` | 復号 |
| POST `/api/export` | `do_POST` | 監査エクスポート（副作用があるため POST） |
| POST `/api/update` | `do_POST` | 更新確認（外向き・利用者起動） |
| POST `/api/backup` | `do_POST` | DB バックアップ |

### 1.3 MCP サーバー（`guardian_ai/mcp_server.py`）

到達方法: `guardianai mcp`（= `python src/main.py mcp`）。stdio 上の JSON-RPC、標準ライブラリのみ、ネットワークなし。
読み取り専用ツール5件（`_TOOLS`）。実行・ファイルアクセス・書き込みは公開されていない。

| ツール名 | 実装 | 備考 |
|---|---|---|
| `classify_request` | `_tool_classify` | 分類＋第一原理の計画のみ。実行も監査記録もしない |
| `scan_sensitive` | `_tool_scan` | 機密パターンの「名前」だけを返す（秘密そのものは返さない） |
| `redact_text` | `_tool_redact` | 機密箇所を `<REDACTED:name>` に置換 |
| `audit_integrity` | `_tool_audit_integrity` | 監査 DB の整合性検証 |
| `list_agents` | `_tool_list_agents` | エージェント種別と複雑度→モデルの対応 |

テキスト引数の上限は `_MAX_TEXT` = 100,000 字。

### 1.4 核モジュール（`src/guardian_ai/`）

| モジュール | 主要な識別子 | 役割 |
|---|---|---|
| `router.py` | `Router.analyze()` / `classify_agent()` / `estimate_complexity()`、`AgentType`（7種）、`RouterConfig.select_model()` | キーワード分類（日英中韓）と複雑度→モデル選択 |
| `first_principles.py` | `FirstPrinciples.think()` / `reconstruct()` | 前提の問い直し→基本要素→未知の明示→計画の再構成。決定的・LLM 非依存 |
| `executor.py` | `Executor.execute()`、`_find_local_files()`、`_extract()`、`_verify_unknowns()`、`_llm_synthesize()` | 計画の実行。取り込み→抽出→未知の照合→統合 |
| `ollama_inference.py` | `OllamaClient`（`available()` / `models()` / `loaded()` / `pick_model()` / `generate()` / `chat()`） | ローカル Ollama 専用クライアント（標準ライブラリ HTTP） |
| `db.py` | `init_database()`、`audit_log()`、`record_tasks()`、`verify_audit_chain()`、`verify_backup_chain()`、`verify_export_entries()`、`export_audit()`、`backup_database()`、`audit_chain_evidence_advisories()` | 監査 DB・HMAC チェーン・改ざん検知・エクスポート/バックアップ |
| `encryption.py` | `Encryption.encrypt()` / `decrypt()` | AES-256-GCM。形式は base64(iv 12B ‖ 暗号文 ‖ タグ 16B) |
| `kms.py` | `get_key()`、`key_reinitialization()`、`KeyConfigurationError` | 鍵の解決（環境変数→鍵ファイル）。鍵は32バイト |
| `compliance.py` | `scan_sensitive()`、`redact()`、`audit_integrity()`、`check_compliance()`、`doctor_checks()` | 機密走査・墨消し・整合性・自己点検 |
| `config_store.py` | `read_config()`、`outbound_block_reason()`、`NO_NETWORK_MESSAGE` | `config.json` の読み取りと外向き遮断判定（破損時は fail-closed） |
| `paths.py` | `data_dir()`、`env()` | データ置き場の決定と環境変数の互換読み |
| `licensing.py` | `verify_license()`、`license_status()`、`PRODUCT` | ライセンス検証（製品名 `GuardianAI`、旧名も受理） |
| `local_search.py` | `LocalSearch.search_files()` / `find_file()` / `search_text()` / `search_all()` | ローカルファイル検索（Executor の取り込みが使用） |

エージェント7種（`AgentType` / DB の `AGENTS` 種データ）:
`accounting` / `legal` / `hr` / `it` / `developer` / `medical` / `general`（キーワード無一致時の既定）。

DB テーブル（`db.py` の `init_database`）: `agents` / `audit_logs` / `chain_state` / `tasks` / `task_queue`。
更新・削除を禁じるトリガー6件（`_EXPECTED_TRIGGERS`）: `audit_no_update` / `audit_no_delete` /
`queue_no_update` / `queue_no_delete` / `tasks_no_update` / `tasks_no_delete`。
チェーンの高水位（high-water）証跡は DB 本体とは別のストア（`.shield_keys` 配下）に置かれ、バックアップには含めない。

## 2. 核の流れ（最初の成功まで）

### 2.1 対話 CLI でリクエストを1件処理する（設計上の値）

| # | 操作 | 識別子 |
|---|---|---|
| 1 | `python src/main.py` を起動する | `main()` |
| 2 | プロンプト `guardianai@>` にリクエストを1行入力する | `Router.analyze()` |
| 3 | 結果（分類・計画・抽出結果＋任意で `[LLM 推論]`）が表示され、思考経路が監査に記録される | `Executor.execute()` / `show_result()` / `audit_log()` |

操作は実質2回（起動＋1行入力）。これはコードから数えた**設計上の値**であり、
実機での通し確認は**未検証**。チェーン破損時は手順の前に確認応答が1回増える。

ワンショット形: `python src/main.py status --json` のように引数で1コマンドだけ実行して終了できる。

### 2.2 ダッシュボードで処理する（設計上の値）

| # | 操作 | 識別子 |
|---|---|---|
| 1 | `python src/main.py ui`（凍結 exe はダブルクリックで自動） | `webui.serve()` |
| 2 | ブラウザで開いた画面の `#req` に入力し `#run` を押す | `submit()` → POST `/api/request` |
| 3 | `#result` に結果、`#audit` に監査履歴が表示される | GET `/api/history` |

これも**設計上の値**。実ブラウザでの実測は**未検証**。

### 2.3 処理パイプライン（1リクエストの内部手順）

1. 分類: `Router.classify_agent()` がキーワードで7種から選択（無一致は `general`）。
   複雑度は `estimate_complexity()`（「計画/プラン/plan」を含む＝complex、12字以下＝simple、それ以外＝medium）。
2. 計画: `FirstPrinciples.think()` が questioned / fundamentals / unknowns / plan を返す。
   計画の段は ingestion → extraction → verification（未知がある時）→ delegation（complex のみ）→ synthesis → audit。
3. 実行: `Executor.execute()` が段を実行する。
   - 取り込み: リクエスト文中のファイル参照を `_find_local_files()` が解決（上限は第3節）。
   - 抽出: エージェント別パターン `_AGENT_PATTERNS` で決定論的に抽出。
     医療（medical）で機密パターンまたは個人識別フィールドマーカー（`_PHI_FIELDS`）があれば抽出前にブロック。
   - 照合: 未知を原文と突き合わせる `_verify_unknowns()`。
   - 統合: 決定論的な統合。Ollama が応答すればその範囲で LLM 統合を補い、`[LLM 推論]` と明示する（事実とは区別）。
4. 監査: 思考経路ごと `audit_logs` に HMAC チェーン付きで記録（`audit_log()`）、作業段は `record_tasks()` が署名付きで記録。

## 3. 上限と定数

| 項目 | 値 | 出所 |
|---|---|---|
| エージェント種別 | 7種 | `router.AgentType` / `db.AGENTS` |
| モデル選択（コード既定） | default `llama3:8b`、simple/medium `llama3:8b`、complex `llama3:70b` | `RouterConfig` |
| モデル選択（実効値） | 全複雑度とも `llama3.2:1b` | 同梱 `config/model_selector.json` がコード既定を上書きする |
| 取り込みファイル数 | 最大3件（`MAX_FILES`） | `executor.py` |
| 取り込みファイル大きさ | 1件 64KiB 以下（`MAX_FILE_BYTES` = 64×1024） | `executor.py` |
| LLM 統合のタイムアウト | 300秒（証拠は最大8件までプロンプトに含める） | `Executor._llm_synthesize()` |
| Ollama 接続 | `http://127.0.0.1:11434`（`DEFAULT_HOST`）、既定タイムアウト3.0秒 | `ollama_inference.py` |
| `history` 表示件数 | テキスト既定10件／`--json` 既定50件（いずれも引数で可変） | `main.py` |
| `tasks` 表示件数 | 最新20件 | ヘルプ文（`_CLI_STR`） |
| エクスポート保持 | 最新10件（`audit_export_*.enc`、置き場は DB と同じフォルダ、ファイル 0o600） | `db.export_audit()` / `_prune_rotated_files(keep=10)` |
| バックアップ保持 | 最新10件（`backups/audit-*.db`、フォルダ 0o700・ファイル 0o600） | `db.backup_database()` |
| Web UI | 127.0.0.1:8765、POST 本文上限 65,536 バイト | `webui.HOST/PORT`、`do_POST` |
| MCP テキスト引数 | 100,000 字（`_MAX_TEXT`） | `mcp_server.py` |
| 暗号 | AES-256-GCM、鍵32バイト、iv 12バイト、タグ16バイト | `encryption.py` / `kms._KEY_BYTES` |
| 鍵の出所（優先順） | 環境変数 `GUARDIANAI_KEY_<SERVICE>` → 共有 `GUARDIANAI_KEY`（旧名 `SHIELDAI_*` も互換読み）→ 鍵ファイル（Windows は DPAPI で保護）→ 新規生成して保存 | `kms.get_key()` / `_env_key()` |
| データ置き場 | 優先順: `GUARDIANAI_DATA_DIR` 環境変数 → 凍結 exe は `%LOCALAPPDATA%/GuardianAI` → zipapp 等は `~/.guardianai` → 通常のソース配置では `src/guardian_ai/` 自身。専用置き場は POSIX で 0o700 | `paths.data_dir()` |
| 監査 DB ファイル名 | `shield_ai.db`（旧名のまま。改名していない） | `db.DB_PATH` |
| 設定ファイル | `data_dir()/config.json`（0o600）。キー: `lang`（ja/en）、`no_network`（on/off） | `config_store.py` / `main._write_config()` |
| 外向き通信 | `update`（GitHub Releases 照会）と `report`（Issue をブラウザで開く）のみ。`GUARDIANAI_NO_NETWORK` 環境変数または `no_network=on` で両方を遮断。config 破損時も遮断（fail-closed） | `config_store.outbound_block_reason()` |

## 4. 確かめ方

- テスト全走: `python src/test_auto.py`（`src/test_files/test_*.py` を生成して実行）。
  2026-12-12 実測: **85件中 85件 PASS**（この地図の追加前後で不変）。
- コマンド一覧の正: `python src/main.py help` の出力（`_CLI_STR[lang]["help"]`）。
- モデル実効値の再確認: `config/model_selector.json` の `model_selector` 節を読む（コード既定と異なる点に注意）。
- Web API の再確認: `webui.py` の `_Handler.do_GET` / `do_POST` のパス分岐を grep する。
- MCP ツール数の再確認: `mcp_server.py` の `_TOOLS` のキー数を数える。
- 上限の再確認: `executor.py` の `MAX_FILES` / `MAX_FILE_BYTES`、`mcp_server.py` の `_MAX_TEXT`、
  `webui.py` の `length > 65536` を grep する。
- 健全性の目視: `python src/main.py doctor --json`（8項目＋ `all_ok`）、`python src/main.py status --json`。

## 5. 未検証・未確認

- 2.1 / 2.2 の操作数はコードから数えた設計上の値。実機（Windows 実機・凍結 exe・実ブラウザ）での通し実測は未検証。
- Ollama 実デーモンとの接続・モデル応答は、この地図の作成環境では未検証（コードとテストからの記載）。
- 凍結 exe / zipapp（`deploy.py --deploy` → `dist/guardianai.pyz`、`scripts/build_exe.py` → `dist/guardianai.exe`）の実ビルド・実機起動は未検証。
