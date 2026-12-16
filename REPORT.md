# REPORT: GuardianAI license `issued` フィールド棚卸し

## 結論

`verify_license` の棚卸しで 2 件の検証漏れを確認し、どちらも既存フィールドと同じ「型不正は理由つきで拒否」契約へ揃えた。

1. `issued` はスキーマ上 `"ISO-8601"` と規定され、初版・現行の `scripts/license_keygen.py` が常に出力するにもかかわらず、欠損・非文字列・解釈不能な文字列でも valid になっていた。
2. `expires` は truthy な値だけが検査され、`False` / `0` / `''` / `[]` は valid になっていた。スキーマは `"ISO-8601"|null` なので、これらは `None` 以外の不正な発行期限値である。

実害判定: `issued` は現状 CLI/UI の表示値としては使われていない。しかし license 検証結果は signed metadata を product truth として扱う境界であり、`valid=True` がスキーマ外の発行日を黙って承認する状態だった。`expires` の falsey 不正値は truthiness 判定をすり抜け、永続 license と同じ扱いになっていた。どちらも署名があるだけでは防げず、署名後の shape validation が必要な漏れだった。

## 棚卸し表

| 層 | フィールド | 変更前の検証 | 実害判定 | 対応 |
|---|---|---|---|---|
| envelope | `license` | 必須・dict であることを確認。欠損・非 dict は拒否。 | 既に fail-closed。 | 変更なし |
| envelope | `signature` | truthy 確認後、Ed25519 検証で base64/signature 不正を拒否。非文字列の truthy 値も cryptographic verification を通らず拒否される。 | valid に抜ける経路は確認できず。型専用の理由にはならないが、理由つきで拒否される。 | 変更なし |
| license | `product` | `GuardianAI` / legacy `ShieldAI` 以外は型に関係なく拒否。 | 既に fail-closed。 | 変更なし |
| license | `licensee` | 必須・str。非 str は `bad licensee field` で拒否。 | 既存契約どおり。 | 変更なし |
| license | `seats` | 必須・int、bool 除外。非 int は `bad seats field` で拒否。 | 既存契約どおり。席数の意味論（0/負数）は本レーン対象外。 | 変更なし |
| license | `issued` | 未検証。欠損、`None`、数値、dict、解釈不能な文字列でも valid。 | license schema が必須の ISO-8601 と規定し、keygen が初版から常に出力する正式 metadata を検証せず valid と判定していた。 | 必須・str・`datetime.fromisoformat` で解釈可能であることを要求。不正は `bad issued field` で拒否。 |
| license | `expires` | truthy な値は str + ISO date として検査、期限切れも拒否。ただし falsey な非 null 値は未検査で valid。 | `False` / `0` / `''` / `[]` が perpetual license と同じ扱いになり、型契約をすり抜けていた。 | `None` は perpetual、その他は必ず str + ISO date。不正は `bad expires field` で拒否。 |
| license | `features` | 省略時 `[]`。指定時は list[str] のみ許可。 | PR #35 の契約どおり。 | 変更なし |

補足: license payload や envelope の未知の追加フィールドは `verify_license` が読み取らず、現在の consumer も存在しない。署名 canonical JSON には含まれるが、無視される未知フィールドを拒否すると forward compatibility を損なうため棚卸し上の欠陥とは判定しなかった。

## 是正内容と根拠

- `src/guardian_ai/licensing.py`
  - `issued` を必須の文字列として読み、`datetime.fromisoformat` で解釈不能な値を拒否。
  - `expires` の判定を truthiness から `is not None` へ変更し、`None` 以外の falsey 値も型・日付検査へ通す。
  - 期限切れ判定、perpetual license の意味、license の失効条件、製品表示は変更していない。
- `src/test_auto.py`
  - 正規 license fixture に keygen と同じ ISO-8601 `issued` を追加。
  - `license_shape` に `issued` の欠損、`None`、数値、dict、不正文字列、`expires` の falsey 不正値を拒否する回帰テストを追加。
  - legacy `ShieldAI` fixture と `naming` fixture も正式形へ揃え、旧 product 名の互換テストが実際に valid な license shape を使うようにした。

根拠: license schema は冒頭コメントで `issued: "ISO-8601"` を必須項目として示し、`expires` だけ `"ISO-8601"|null` と明示している。また初版 ShieldAI keygen・現行 GuardianAI keygen はどちらも `issued` を常に発行する。したがってテスト fixture の `issued` 欠損は既存互換対象ではなく、fixture が schema へ追従していなかっただけと判断した。

## 検証

実行環境: Linux、Python 3.12.3、`~/workspace/tmp-work/guardian-venv/bin/python`。

- `python -m py_compile src/guardian_ai/licensing.py src/test_auto.py`: 成功。
- focused probe（一時 Ed25519 keypair で署名した license を生成し、`verify_license` を直接呼ぶ）:
  - valid license: valid。
  - `issued` 欠損 / `None` / `123` / `{}` / `'not-a-date'`: すべて invalid、理由は `bad issued field`。
  - `expires` が `False` / `0` / `''` / `[]`: すべて invalid、理由は `bad expires field`。
- `~/workspace/tmp-work/guardian-venv/bin/python src/test_auto.py` 全走:
  - 対象テスト `[3/86] test_license_shape.py: PASS`。
  - 全体 `Total: 86, Passed: 86, Failed: 0`。
  - report: `src/test_reports/report_20261215_223017.json`（生成物は gitignore 対象）。

## 未検証事項

- 実在する顧客 license / vendor private key を使った検証はしていない。vendor private key は gitignored `.vendor/` にある設計で、この作業ツリーには存在しない。
- Windows frozen exe、installer、macOS artifact は未検証。変更箇所は pure Python の license shape validation で、今回の Linux 全走テスト以外の platform artifact は作っていない。
- UI/CLI の表示変更は意図的にしていないため、browser manual check はしていない。
- `issued` の timezone 必須化、未来日拒否、`expires` との前後関係などの意味論はレーン対象外なので検証・変更していない。

## ループへの還元

- license schema へ新しい metadata field を追加するときは、署名対象に入れるだけでなく `verify_license` の shape validation と `license_shape` の signed fixture を同時に更新するべきである。署名は canonical payload の完全性を示すが、field の型や必須性を意味しない。
- 次回以降の棚卸し seed として、`signature` の非文字列入力は fail-closed だが理由が `signature invalid - file is forged or tampered` に寄る点だけが残っている。実害は確認できなかったが、理由の正確性をさらに揃えるなら別レーンで検討できる。
- `expires` の falsey bypass は truthiness を validation 条件に使うと再発し得ることを示す。nullable field は `if value is not None` を入口にするのが安全である。

## 選ばなかった案と理由

- `issued` が現状未使用なので変更しない案: 不採用。schema が必須 ISO-8601 で、keygen が初版から常に出力しており、license verifier が malformed metadata を valid と宣言する状態を残すため。
- 型だけ見て日付として解釈不能な文字列を許可する案: 不採用。schema は単なる string ではなく ISO-8601 と規定しており、`expires` と同様 parseability まで検証する方が契約に一致する。
- `issued` を CLI/UI/`verify_license` の戻り値へ追加する案: 不採用。今回の漏れは validation であり、表示面や公開出力 shape の拡張はレーン範囲外。既存 consumer も必要としていない。
- `signature` に型専用エラーを追加する案: 不採用。非文字列でも検証に合格する経路は無く、fail-closed かつ理由つきで拒否されているため。実害ベースでは `issued` / `expires` の acceptance gap より優先度が低い。
- 未知フィールドを拒否する案: 不採用。consumer が無い未知フィールドの拒否は forward compatibility を下げ、現状の実害に対応しない。
- timezone 必須化・未来日拒否・`issued <= expires` のような意味論追加: 不採用。レーン指示が license の意味論変更を明示的に対象外としているため。
