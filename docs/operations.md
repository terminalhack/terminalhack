# TerminalHack 運用ガイド

[READMEへ戻る](../README.md) · [ボード・MCP連携](board-mcp.md)

以下のコマンドはリポジトリまたは配布ZIPのルートで実行します。

## 初回セットアップ: インベントリと認証情報

### 1. ローカル用 inventory を作る

実運用の接続先や keyring identifier は公開リポジトリに置かないでください。ローカル専用ファイルとして `inventory.local.yaml` を作るのがおすすめです。このファイルは `.gitignore` 済みです。

```bash
cp examples/inventory.yaml inventory.local.yaml
```

最小構成の例:

```yaml
defaults:
  port: 22
  username: admin
  device_type: cisco_ios
  auth:
    use_agent: false

groups:
  edge-routers:
    vars:
      device_type: cisco_ios
    auth:
      password_var: EDGE_ROUTER_PWD
    devices:
      - name: r1
        host: 10.0.0.1
      - name: r2
        host: 10.0.0.2
```

確認:

```bash
uv run terminalhack inventory list -i inventory.local.yaml
```

### 2. パスワードを OS keyring に保存

インベントリにはパスワード本体を書きません。`password_var` に書いた識別子だけを保存し、実際の秘密値は OS keyring に登録します。

```bash
uv run terminalhack creds set EDGE_ROUTER_PWD
```

実行すると安全なプロンプトが出るので、そこでパスワードを入力します。値は画面に表示されません。

削除する場合:

```bash
uv run terminalhack creds delete EDGE_ROUTER_PWD
```

GUI からも登録できます。Web GUI 起動後に `/credentials` を開くと、inventory で参照されている identifier が `present` / `missing` / `unknown` で表示されます。

## ローカル Web GUI を起動する

### 最短起動

ローカル PC だけで使う場合は、loopback bind のため認証なしで起動できます。

```bash
uv run terminalhack web -i inventory.local.yaml --host 127.0.0.1 --port 8765 --open
```

ブラウザが自動で開かない場合は、次の URL を開いてください。

```text
http://127.0.0.1:8765/
```

起動に成功すると、ターミナルには次のような表示が出ます。

```text
terminalhack web: serving inventory.local.yaml on http://127.0.0.1:8765
  authentication: disabled (loopback bind)
```

### Token 認証を有効にして起動

Web 画面自体のログイン認証を確認したい場合、または共有端末で明示的に認証をかけたい場合は `--token` を指定します。

```bash
uv run terminalhack web \
  -i inventory.local.yaml \
  --host 127.0.0.1 \
  --port 8765 \
  --token "replace-with-a-random-token"
```

起動ログには token と login URL が一度だけ表示されます。

```text
terminalhack web: serving inventory.local.yaml on http://127.0.0.1:8765
  auth token: replace-with-a-random-token
  login URL : http://127.0.0.1:8765/auth/login
```

ブラウザで `http://127.0.0.1:8765/` を開くと `/auth/login` にリダイレクトされます。ログイン画面には ID / パスワードではなく、起動時に指定した token を入力してください。

認証の確認を curl で行う場合:

```bash
curl -i http://127.0.0.1:8765/
```

token 認証が有効なら、未ログイン状態では `/auth/login` への `303 See Other` が返ります。

### 別マシンからアクセスする場合

`0.0.0.0` など loopback 以外に bind する場合、token 認証は必須です。`--token` を省略するとランダム token が自動生成され、起動ログに表示されます。

```bash
uv run terminalhack web -i inventory.local.yaml --host 0.0.0.0 --port 8765
```

注意: Web GUI は運用端末向けのローカルツールです。インターネットへ直接公開しないでください。必要な場合は VPN、踏み台、リバースプロキシ認証などで追加保護してください。

## Web GUI の基本操作

### ライブ実行

ブラウザで `/run` を開き、selector とコマンドを入力して実行します。selector は CLI と同じ DSL を使えます。

- `r1,r2`: デバイス名を直接指定
- `g:edge-routers`: グループ指定
- `t:production`: タグ指定
- `t:critical,!t:tokyo`: critical タグを含み tokyo タグを除外
- `t:sdwan !C8375-E-G2-1 !C8375-E-G2-2`: sdwan タグのうち、指定した 2 台だけ除外

selector の区切りは comma と空白のどちらも使えます。Web GUI ではスペース区切りのほうが入力しやすく、CLI では shell の解釈を避けるため quote してください。

```bash
uv run terminalhack run -i inventory.local.yaml -s 't:sdwan !C8375-E-G2-1 !C8375-E-G2-2' "show version"
```

ライブページでは機器ごとの xterm.js ペインに stdout/stderr が流れ、完了・失敗・キャンセル状態が反映されます。WebSocket は切断時に replay 付きで再接続し、無通信時は heartbeat と stale-socket watchdog で復旧します。

最初の疎通確認には、影響の小さい read-only コマンドを 1 台だけに実行してください。

```text
show version
```

### インベントリ編集

`/inventory/edit` では defaults、group、device をフォームで作成・更新できます。保存前に YAML を読み込み直して検証し、成功時は元ファイルのバックアップを作成してから atomic replace します。

同じ画面から現在の YAML を export したり、`.yaml` / `.yml` を import して検証済みインベントリへ置き換えたりできます。

### 認証情報の登録

`/credentials` は `terminalhack creds set/delete` の GUI 版です。保存済み secret の値は表示されません。ページ上では、参照されている identifier の状態だけを確認できます。

## CLI / TUI の基本操作

グループに対して一括コマンド実行:

```bash
uv run terminalhack run -i inventory.local.yaml -g edge-routers "show version"
```

TUI を起動して対話的に操作:

```bash
uv run terminalhack tui -i inventory.local.yaml
```

プレイブックを実行:

```bash
uv run terminalhack play examples/playbooks/audit-config.yaml -i inventory.local.yaml
```

## Jump host と vManage mode

通常の jump host は同じ `(host, port, username)` を使う複数デバイス間で SSH tunnel を共有します。
Cisco SD-WAN vManage を経由して配下 edge に接続する場合は、`jump_host.mode: vmanage` を指定します。
この mode では vManage への接続情報を `jump_host` に、edge の認証情報を `auth` に分けて記述します。

```yaml
groups:
  sdwan-edge:
    jump_host:
      mode: vmanage
      host: vmanage.example.com
      port: 22
      username: admin
      password_var: VMANAGE_PASSWORD
      edge_port: 830
      shell_command: vshell
      terminal_setup_command: terminal length 0
    auth:
      password_var: EDGE_PASSWORD
    devices:
      - name: edge-01
        host: 10.0.0.11
        username: admin
        device_type: cisco_ios
```

`vmanage` mode では edge 側 SSH port の既定値が `830` になります。
device に `port` を明示した場合はその値が優先されます。

実行時の接続フローは次の通りです。

```text
terminalhack
  -> SSH login to vManage
  -> run shell_command (usually `vshell`)
  -> run `ssh -p <edge_port> <edge_username>@<edge_host>`
  -> answer host-key confirmation if needed
  -> answer edge password prompt
  -> run terminal_setup_command
  -> run user commands
```

vManage のログインパスワードと edge のログインパスワードは別々の keyring identifier にしてください。

```bash
uv run terminalhack creds set VMANAGE_PASSWORD
uv run terminalhack creds set EDGE_PASSWORD
```

インベントリには `password_var` などの識別子だけを保存します。
実際のパスワードは OS keyring に保存してください。

## Web GUI のページ構成

`terminalhack web` 起動後、左ペインのナビゲーションから以下にアクセスできます。


| パス             | 用途                                      |
| -------------- | --------------------------------------- |
| `/`            | ダッシュボード（最近のセッション、ガードレール件数など）            |
| `/board` | Cookout風のチャンネル・スレッド・承認ボード |
| `/mcp` | MCP連携設定・ローカルAIへの相談・承認と監査ログ |
| `/inventory`   | インベントリ閲覧（デバイス・グループ・タグ）                  |
| `/inventory/edit` | インベントリの defaults / groups / devices 編集、YAML export/import |
| `/inventory/export` | 現在のインベントリ YAML をダウンロード                  |
| `/inventory/import` | YAML import 用 POST エンドポイント                   |
| `/run`         | Web から selector + コマンドを指定してライブ実行              |
| `/run/{sid}`   | 実行中／完了済み Run のライブビュー（xterm.js ペイン + cancel） |
| `/ws/run/{sid}` | Run イベントの WebSocket ストリーム（snapshot + replay + heartbeat） |
| `/sessions`    | セッション一覧／詳細／生ログ表示                        |
| `/diff`        | セッション同士・任意テキスト同士の構造化 diff               |
| `/guardrails`  | アクティブなガードレールの一覧と試打フォーム                  |
| `/credentials` | OS キーリングの認証情報の登録・削除（**書き込み専用**、値は表示しない） |
| `/auth/login`  | トークン認証ページ（loopback 以外で起動した場合）           |


`Accept: application/json` を付けると多くのページが JSON を返すため、`curl`
からのチェックにも使えます。`POST /run/start` は JSON クライアントに
`session_id` と redirect 先を返し、ブラウザでは PRG/HX-Redirect で
`/run/{sid}` に遷移します。

## 実行基盤のアーキテクチャ

```
TUI (Textual) ──┐
CLI (Typer)  ───┤
Web (FastAPI) ──┴─→ Core Engine (asyncio) ─→ SSH Layer (AsyncSSH) ─→ Devices
                                          │
                                          └─→ Storage (raw logs + SQLite index)
                                          └─→ OS Keyring (secrets, write-only)
```

- **Core Engine** は `asyncio` ベースで複数接続を同時に駆動し、出力を
Sink（TUI / WebSocket / ログファイル）にブロードキャストします。
- **Web GUI** は参照系（インベントリ・ログ・diff・ガードレール）に加え、
`RunRegistry` と `WebSocketHubSink` を使ったライブ実行を提供します。
新規接続には session snapshot と replay buffer を送り、その後 live tail を
配信します。
- **Inventory editor** は YAML を検証してからバックアップ付きで atomic write し、
保存後は `AppState` を差し替えて Web GUI に即時反映します。
- **SSH Layer** は通常 jump host を共有 cache として扱います。`jump_host.mode: vmanage`
では vManage に SSH 接続し、対話シェル上で `vshell` と edge 向け `ssh -p 830 ...`
を実行してからユーザー指定コマンドを流します。
- **認証情報** は OS keyring に保存し、Web でも値は表示しません。loopback
以外で Web GUI を公開する場合は token 認証を必須にしてください。

## トラブルシュート

### Web GUI が開けない

まずサーバが起動しているか確認します。

```bash
lsof -nP -iTCP:8765 -sTCP:LISTEN
```

何も表示されない場合は、Web サーバが起動していません。もう一度起動してください。

```bash
uv run terminalhack web -i inventory.local.yaml --host 127.0.0.1 --port 8765 --open
```

`Address already in use` が出る場合は、別プロセスが `8765` を使っています。別ポートで起動するか、既存プロセスを停止してください。

```bash
uv run terminalhack web -i inventory.local.yaml --host 127.0.0.1 --port 9876 --open
```

### ログイン画面が出ない

`127.0.0.1` / `localhost` で起動し、`--token` を指定していない場合、Web 認証は無効です。これはローカル専用利用を簡単にするための仕様です。

ログイン画面を確認したい場合は token 付きで起動してください。

```bash
uv run terminalhack web -i inventory.local.yaml --host 127.0.0.1 --port 8765 --token "replace-with-a-random-token"
```

ブラウザでは ID / パスワードではなく、起動時に指定した token を入力します。

### `/credentials` が `missing` を表示する

inventory の `password_var` / `enable_password_var` / `jump_host.password_var` が OS keyring に未登録です。CLI で登録できます。

```bash
uv run terminalhack creds set IDENTIFIER_NAME
```

例:

```bash
uv run terminalhack creds set VMANAGE_PASSWORD
uv run terminalhack creds set SDWAN_EDGE_PASSWORD
```

登録後、`/credentials` を再読み込みして `present` になっていることを確認してください。

### `AuthenticationError` が出る

代表的な原因:

- keyring identifier が未登録
- 登録したパスワードが誤っている
- vManage 用 password と edge 用 password の identifier を取り違えている
- SSH agent / key path の設定が inventory と一致していない

まず `/credentials` で対象 identifier が `present` か確認し、次に 1 台だけを選んで `show version` を実行してください。

### vManage 経由で edge ではなく vManage 上の結果が返る

`jump_host.mode: vmanage` と `shell_command: vshell` を確認してください。

```yaml
jump_host:
  mode: vmanage
  shell_command: vshell
  edge_port: 830
```

ログに `vmanage#` / `vmanage2#` のようなプロンプトが残り、edge 側コマンドではなく vManage CLI の構文エラーが出る場合は、vManage の CLI プロンプトや `vshell` の挙動が環境依存で異なる可能性があります。まず 1 台だけで `show version` を実行し、セッションログのプロンプトと出力を確認してください。

### `--More--` で止まる

ページャが無効になっていない可能性があります。inventory の `terminal_setup_command` を機器に合うコマンドへ変更してください。

Cisco IOS/IOS-XE 系:

```yaml
terminal_setup_command: terminal length 0
```

vManage CLI 側で実行している場合:

```yaml
terminal_setup_command: screen-length 0
```

実際にどちらのプロンプト上でコマンドが実行されているかは、セッションログで確認できます。

### `SSL_CERT_FILE` の警告が出る

次のような警告だけで Web GUI が起動している場合、基本機能には影響しません。

```text
warning: Ignoring invalid `SSL_CERT_FILE`. File does not exist: ...
```

気になる場合は、シェルの `SSL_CERT_FILE` 環境変数が存在しないファイルを指していないか確認してください。

