# REPORT-wave5-guardian39

- branch: `lane/wave5-guardian39`
- base: `main` `9fb920c`（guardian38 取り込み後）
- push: `origin/lane/wave5-guardian39` 済み（PR は作成していない）

## 対象と仮説

対象は監査チェーン high-water anchor と presence marker の初期書込み経路。`state.json` の GuardianAI `next_focus` と patterns.md P-13 を確認し、「`_record_chain_highwater` / `_record_chain_highwater_presence` の失敗が best-effort に握り潰され、anchor が一度も存在しない環境では guardian38 の欠落判定の対象外になる」という仮説を現行 main `9fb920c` で probe した。

## 修正前の再現実測（main 9fb920c）

probe では、環境起因の一時的失敗を再現するため high-water store への `sqlite3.connect` だけを失敗させた。失敗中でも監査行の commit 自体は成功し、`audit_log` は正常 return した。失敗を解除した後の verify は、store も presence marker も無いのに緑だった。

```text
during failure: audit_log returned 1 store_exists= False marker_exists= False
after transient failure cleared: {
  'verify_ok': True,
  'entries': 1,
  'highwater_anchor': False,
  'reason': None,
  'store_exists': False,
  'marker_exists': False,
}
```

presence marker 側も同型だった。store row 自体は書けたが marker の `write_text` だけを失敗させると、`audit_log` は正常 return し、marker が無いまま verify が緑になった。

```text
during marker failure: audit_log returned 1 store_exists= True marker_exists= False
after transient marker failure cleared: {
  'verify_ok': True,
  'entries': 1,
  'highwater_anchor': True,
  'reason': None,
  'store_exists': True,
  'marker_exists': False,
}
```

したがって仮説は実在した。初回 anchor または presence marker の書込み失敗が利用者に見えず、`highwater_anchor: false`（または marker 無しの `true`）の正常 degrade に化ける fail-open 経路だった。

## 修正後の実測マトリクス

| パターン | 修正後の実測 |
|---|---|
| 初回 high-water store 書込み失敗 | `RuntimeWarning` を発行。失敗解除後の verify は `ok: false`, `highwater_missing: true` |
| 初回 presence marker 書込み失敗 | `RuntimeWarning` を発行。store row は有効でも `ok: false`, `highwater_marker_missing: true` |
| 既存 signed chain の `init_database` 時 anchor 書込み失敗 | `init_database` が warning を surface。verify は `ok: false`, `highwater_missing: true` |
| 新規 install / 0行 / store 無し | 従来どおり `ok: true`, `entries: 0`, `highwater_anchor: false` |
| 正常に anchor 済みの既存チェーン | 従来どおり `ok: true`, `highwater_anchor: true` |
| backup の内部検証 | backup path には live path 用 high-water が無いのが正常なので strict anchor を要求しない。`backup_outdated_verify` など既存テストは全て PASS |

代表出力:

```text
RuntimeWarning: audit high-water anchor is missing or could not be updated; audit verification will fail closed

after transient failure cleared: {
  'verify_ok': False,
  'highwater_anchor': False,
  'reason': 'audit rows exist but the initial high-water anchor is missing - the anchor write failed or rollback evidence was removed',
  'store_exists': False,
  'marker_exists': False,
}

after transient marker failure cleared: {
  'verify_ok': False,
  'highwater_anchor': True,
  'reason': 'audit high-water presence marker is missing - the marker write failed or anchor evidence was removed',
  'store_exists': True,
  'marker_exists': False,
}
```

rollback を証明できるのは high-water row 自体が有効で live chain より先を指す場合だけなので、初期 anchor/marker 欠落では `rollback_detected` を付けず、guardian38 と同じ方針で fail-closed な欠落として報告する。

なお、失敗後に環境が回復し、再度 `init_database` が成功すると、現状は trust-on-first-use anchor が作成され verify は緑に戻る。実測では `before repair: ok=False`、成功した init 後は `entries=1, highwater_anchor=True, ok=True` だった。pre-highwater install の upgrade と区別不能なため、この回復自体は今回は残し、即時 warning と失敗中の fail-closed を守りの境界にした（次の種参照）。

## 修正内容

- `src/guardian_ai/db.py`
  - `_record_chain_highwater_presence` を `bool` 化し、marker が通常ファイルとして存在するか、実際に書けたかを返す。`OSError` を成功扱いしない。
  - high-water row が有効でも presence marker を完了できない場合は `_record_chain_highwater` を失敗として返す。
  - `audit_log` / `init_database` は high-water anchor を記録できなかった場合に `RuntimeWarning` で surface する（監査行の commit を巻き戻せないが、失敗を黙らない）。
  - verify の live-chain 経路では、監査行があるのに high-water store/row が無い状態を `ok: false`, `highwater_missing: true` にする。
  - 有効な high-water row があるのに presence marker が無い状態も `ok: false`, `highwater_marker_missing: true` にする。marker は通常ファイルとして判定する。
  - backup の内部検証は従来どおり自己完結にするため、strict high-water 要求を外す。live chain 側は引き続き strict に検証する。
- `src/guardian_ai/webui.py`
  - verification cache の high-water scope を marker の通常ファイル判定に合わせ、marker の形だけが変わった場合に cached green を再利用しない。
- `src/test_auto.py`
  - `chain_highwater_initial_write_failure` を追加。audit 時の store 書込み失敗、audit 時の marker 書込み失敗、init 時の anchor 書込み失敗、新規 install の正常系をカバーする。
  - `chain_delimiter_boundary_tamper` / `chain_metadata_authenticated` では、既存 signed chain を手で作った後に production と同じく `init_database` の anchor lifecycle を通すよう setup を調整した。検証対象の assertion は弱めていない。

## テスト結果

baseline は台帳どおり `main 9fb920c` で 69/69 PASS。今回は回帰テストを1件追加し、テスト削除・弱体化なしで 69 → 70。

最終実行:

```sh
/home/hatch/workspace/tmp-work/guardian-venv/bin/python src/test_auto.py
```

結果:

```text
Total: 70, Passed: 70, Failed: 0
Success rate: 100.0%
```

machine-readable report: `src/test_reports/report_20261209_095216.json` (`passed=70`, `failed=0`)。`git diff --check` も合格。

## 残存する前提・観測

- store と marker の双方を削除し、かつ audit DB も空の初期状態へ巻き戻された場合は、局所証拠が残らず新規 install と区別できない。これは指示どおり既知の範囲外として残した。
- 初回 anchor 書込み失敗後、環境回復後の `init_database` は trust-on-first-use anchor を作成し得る。pre-highwater install の legitimate upgrade と区別できないためで、失敗中は fail-closed、失敗時には warning を出すが、回復後の緑を「無条件に許可するか、人間の明示確認を要求するか」は未解決である。
- presence marker は存在証拠であり、署名付きの台帳ではない。`.shield_keys` と KMS 鍵の保護という既存の trust boundary は変えていない。

## ループへの還元

### (1) 分類

patterns.md の型としては **P-13 (c) fail-open**。書込み失敗が例外も検証結果も変えずに吞まれ、守りが未構成のまま正常 degrade（`highwater_anchor: false` または marker 無しの `true`）へ化けていた。副次的に P-13 (b)（壊れた1値が別の正常な値へ化ける）でもある。

### (2) 再発点検

`state.json` の GuardianAI.fixed にある過去修正は、現行 branch で対応する回帰テストが残り、最終 70/70 PASS で再発無しを確認した。

- PR #30 WebUI POST body guard → `test_webui_body_shape.py` PASS
- PR #31 RouterConfig complexity guard → `test_router_config_shape.py` PASS
- PR #32 Ollama response shape guard → `test_ollama_response_shape.py` PASS
- guardian33 cache invalidation → `test_webui_audit_rewrite_recheck.py` / `test_webui_verify_scope_boundary.py` PASS
- guardian34 v1 anchor downgrade 拒否 → `test_chain_highwater_v1_downgrade_rejected.py` PASS
- guardian35 export order 保存 → `test_export_roundtrip_order_fidelity.py` PASS
- guardian36 high-water input cache expiry → `test_webui_highwater_cache_expiry.py` PASS
- guardian37 key material fail-closed → `test_key_reinitialization_fail_closed.py` / `test_env_key_material_fail_closed.py` PASS
- guardian38 high-water evidence 欠落 fail-closed → `test_chain_highwater_store_missing_fail_closed.py` PASS

### (3) 次の種

`next_focus` 候補: **high-water 初期書込み失敗からの回復を無人の trust-on-first-use re-anchor で緑に戻してよいか**。現状は失敗中 fail-closed + warning だが、環境回復後の `init_database` は pre-highwater upgrade と区別不能なため anchor を作成し、verify が緑に戻る。次レーンでは crash/一時失敗 → rollback → 回復後 re-anchor の順序 probe を作り、明示的な人間確認・quarantine marker・または現行ポリシの明文化のどれが最小かを決める。
