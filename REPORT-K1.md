# REPORT-K1 — kaname-jmap 修正レーン

- 日付: 2026-11-30
- ブランチ: `fix/jmap-ssrf-userinfo`
- 基点: `main` `8f69820`
- 対象: `crates/kaname-jmap` のみ（依存追加は許可された `url` のみ）

## 変更点

### 1. SSRF ガードの userinfo 迂回を閉塞

- 手書き文字列分割によるホスト抽出をやめ、実 URL パーサー `url::Url` の `host_str()` に基づく `host_from_url` で実接続先ホストを検査するようにした。
- `host_str()` が返す IPv6 リテラル表記 (`[::1]`) は、`IpAddr::parse` に掛ける前に外側の角括弧だけを外す。ホスト解釈自体は URL パーサーに委ねている。
- userinfo 付き URL を `check_url_for_ssrf` で拒否するようにした。公開アドレスでも拒否し、空の userinfo (`https://@host/`) も拒否する。
- `JmapClient::connect` でも base URL の userinfo を接続前に拒否し、実ホスト検査とは別の二重の守りにした。
- `crates/kaname-jmap/Cargo.toml` に `url = "2.5"` を追加した。`url 2.5.8` は reqwest の推移依存として Cargo.lock に既にあり、新しいパッケージ版は増えていない（lock 上は kaname-jmap の依存一覧への追加のみ）。

追加した主な回帰テスト:

- `https://example.com:443@127.0.0.1/` の実ホストが `127.0.0.1` と解釈され、プライベートアドレスとして拒否されること。
- ポート付き userinfo、IPv6 リテラル併用 (`https://user:pw@[::1]:8443/path`) が拒否されること。
- 実接続先が公開アドレスでも userinfo 付き URL が拒否されること。
- ポート・パス付きの通常 URL（直接指定した公開 IPv4/IPv6）が拒否されないこと。
- `connect` が userinfo 付き base URL を接続前に拒否すること。

### 2. 送信拒否時に送信済みフォルダへ残留しないようにした

- `EmailSubmission/set` の `notCreated` 等を `check_set_errors` が検出した場合、`Email/import` で送信済みフォルダへ取り込んだメールを `Email/set` の `destroy` で削除するようにした。
- destroy 自体が失敗した場合は `JmapError::Cleanup` を返し、送信拒否と削除失敗の両方の詳細を呼び出し側へ伝える。
- transport エラー（応答不明）では送信がサーバー側で受理済みかもしれないため、今回の cleanup はサーバー応答上で提出失敗が分かった場合に限定した。

追加した主な回帰テスト:

- `EmailSubmission/set` が `notCreated` を返したとき、5 番目の要求として `Email/set` の `destroy: ["email-1"]` が送られること。
- destroy が `notDestroyed` で失敗したとき、`Cleanup` エラーに送信拒否と削除失敗の両方が残ること。

### 3. HTTP ステータスをエラーに残すようにした

- `call` と `upload_blob` で、本文を JSON 解析する前に `resp.status()` を確認するようにした。
- 成功範囲外の場合は `HTTP 502` / `HTTP 401` 等のステータスを含む `JmapError::Http` を返す。HTML や空本文のエラー応答が「デシリアライズ失敗」に化けないようにした。

追加した主な回帰テスト:

- `call` が 502 + 非 JSON 本文に対して `HTTP 502` を含むエラーを返すこと。
- `upload_blob` が 401 + 非 JSON 本文に対して `HTTP 401` を含むエラーを返すこと。

## テスト基盤について

`kaname-mockserver` は workspace 内に存在するが、今回のレーンでは `url` 以外の新規依存追加が禁止されていたため、dev-dependency としては追加しなかった。代わりに kaname-jmap のユニットテスト内に、loopback TCP 上で固定応答を返す最小限の HTTP/1.1 モックを実装した。テスト専用クライアントでは plain HTTP の loopback を使うが、本番 `connect` が作る client の `https_only(true)` 設定は変更していない。

## 検証結果

実行日: 2026-11-30

```text
cargo fmt --all --check
  pass

cargo clippy --offline -p kaname-jmap --all-targets -- -D warnings
  pass

LIBCLANG_PATH="$HOME/tools/libclang18/usr/lib/llvm-18/lib" \
LD_LIBRARY_PATH="$HOME/tools/libclang18/usr/lib/llvm-18/lib" \
BINDGEN_EXTRA_CLANG_ARGS="-I/usr/lib/gcc/x86_64-linux-gnu/13/include -I/usr/include" \
cargo test -p kaname-jmap
  pass: 92 passed; 0 failed
  doc-tests: 1 passed; 0 failed
```

比較用に、変更前の同一テストは 82 passed / doc-tests 1 passed だった。今回の変更で 10 件のユニットテストを追加した。

## 未検証事項・残存制約

- 実在の TLS 付き JMAP サーバーとの結合テストは実施していない。送信手順と HTTP ステータスは loopback HTTP モックで検証した。
- 外部 DNS への依存を避けるため、通常 URL の通過確認は直接指定した公開 IPv4/IPv6 アドレスで行った。ホスト名の DNS 解決そのものは外部ネットワークでは確認していない。
- workspace 全体のテストはレーン範囲外のため実行していない。`kaname-jmap` の clippy/test/fmt は全て通過している。
- `docs/threat-model.md` は確認したが、今回のレーンでは kaname-jmap 以外の変更禁止条件に従い更新していない。

## 変更ファイル

- `crates/kaname-jmap/src/ssrf_guard.rs`
- `crates/kaname-jmap/src/lib.rs`
- `crates/kaname-jmap/Cargo.toml`
- `Cargo.lock`（kaname-jmap の依存一覧に `url` を追加）
- `REPORT-K1.md`（この報告）
