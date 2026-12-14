# TerminalHack

**複数のネットワーク機器・サーバーに SSH でまとめてコマンドを打ち、結果を見比べて、記録を残す。**
そのためのツールです。全部あなたのパソコンの中で動きます。

ブラウザの画面（Web）、コマンド（CLI）、ターミナルの画面（TUI）の3つの使い方があり、どれも同じ機器一覧とログを使います。

![ダッシュボード](docs/images/dashboard.png)

> このリポジトリは **無料版（Free）** です。AI エージェントに機器の調査を任せる機能は、有料アドオンの **TerminalHack Pro** にあります（[Pro でできること](#pro-でできること)、[購入ページ](https://terminalhack-store.netlify.app)）。

---

## こんなときに

- 「ルーター全台の `show version` を見たい」と思っても、1台ずつログインするのは面倒
- 2台の設定や状態のどこが違うのか、目で見比べるのがつらい
- いつ、どの機器で、何を打って、何が返ってきたかを、あとから確かめたい
- 踏み台サーバーや Cisco SD-WAN の vManage を経由しないと入れない機器がある
- 決まった点検手順で、`write erase` や `reload` のような危ないコマンドが紛れ込まないようにしたい

## 使い方の流れ

```text
① 機器を登録する      ② まとめて実行する      ③ 見比べる・振り返る
   Inventory      →      Run（Web / CLI）   →     Diff / Sessions
   グループ・タグ          並列実行・ライブ出力       機器ごとの差分・全ログ
```

### ① 機器を登録する（Inventory）

機器は YAML ファイルに書きます。画面から追加・編集もできます。グループやタグを付けておくと、「`g:cisco-routers`（グループ全台）」「`t:prod`（prod タグの付いた機器）」のように、まとめて指定できます。

![インベントリ](docs/images/inventory.png)

```yaml
groups:
  cisco-routers:
    devices:
      - name: cisco-r1
        host: 10.0.0.1
        device_type: cisco_ios
        tags: [prod, router]
      - name: cisco-r2
        host: 10.0.0.2
        device_type: cisco_ios
        tags: [prod, router]
```

パスワードはファイルに書かず、パソコンのパスワード保管庫（macOS のキーチェーンなど）に入れられます（Credentials 画面、または `thk creds set`）。SSH の鍵や ssh-agent も使えます。

### ② まとめて実行する（Run）

対象とコマンドを入れて実行すると、全台に同時に送り、出力がその場で流れてきます。

![実行画面](docs/images/run.png)

コマンドでも同じことができます。

```bash
thk run -i inventory.yaml -s g:cisco-routers "show ip bgp summary"
```

```text
[cisco-r2] BGP router identifier 10.255.0.2, local AS number 65001
[cisco-r2] Neighbor        V    AS MsgRcvd MsgSent  Up/Down  State/PfxRcd
[cisco-r2] 10.255.0.1      4 65001    1422    1420  14d02h   12
[cisco-r2] 203.0.113.2     4 65100      14      19  00:12:41 Idle
[cisco-r1] BGP router identifier 10.255.0.1, local AS number 65001
[cisco-r1] Neighbor        V    AS MsgRcvd MsgSent  Up/Down  State/PfxRcd
[cisco-r1] 10.255.0.2      4 65001    1420    1422  14d02h   12
[cisco-r1] 203.0.113.1     4 65100    8912    8905  14d02h   48
session cb384698… done: ok=2 fail=0 duration=0.12s
```

決まった手順は YAML の「プレイブック」にまとめて、`thk play` で繰り返し実行できます。

### ③ 見比べる・振り返る（Diff / Sessions）

同じコマンドの出力を機器どうしで並べ、違う行に色を付けます。下の例では、cisco-r2 だけ `GigabitEthernet0/2` が down になっているのが一目で分かります。前回の実行と今回の実行の比較もできます。

![機器間の差分](docs/images/diff.png)

実行のたびに、機器ごとのログが自動で保存されます（Sessions）。あとから中身を見たり、同じ内容をもう一度実行したりできます。

### 危ないコマンドを止める（Guardrails）

`write erase` や `reload` のような危険なコマンドを、機器の種類ごとのルールで判定します。プレイブック（`thk play`）の実行前に判定し、「止める（BLOCK）」「確認する（CONFIRM）」に当たる手順は、そのままでは実行しません。ルールは自分で追加でき、画面でコマンドを入れると、どのルールに当たるかをその場で確かめられます。

> その場で打つ `thk run` と Run 画面は、入力したコマンドをそのまま実行します（判定しません）。

![ガードレール](docs/images/guardrails.png)

---

## 1分で試す（デモ用の機器つき）

実機がなくても、パソコンの中で動く練習用の機器4台（Cisco 2台、Linux 1台、FortiGate 1台）で試せます。

```bash
git clone https://github.com/terminalhack/terminalhack.git
cd terminalhack
uv sync
uv run python scripts/demo_ssh_lab.py      # 練習用の機器を起動（別のターミナルで）
```

```bash
uv run thk run -i examples/demo-lab.yaml -s g:cisco-routers --insecure-no-host-key-check "show ip interface brief"
```

画面で使うときは、次のコマンドを実行して、表示された URL をブラウザで開きます。

```bash
TERMINALHACK_INSECURE_SSH=1 uv run thk web -i examples/demo-lab.yaml
```

> `--insecure-no-host-key-check` と `TERMINALHACK_INSECURE_SSH=1` は、練習用の機器のためだけの設定です（接続先の確認を省きます）。本物の機器では使わないでください。

## インストール

[uv](https://docs.astral.sh/uv/) を使います。

```bash
uv tool install "terminalhack @ git+https://github.com/terminalhack/terminalhack.git"
thk web
```

初回はサンプルの機器一覧が作られます。コマンドの一覧は `thk --help` で見られます。

| コマンド | できること |
|---|---|
| `thk web` | ブラウザの画面を開く |
| `thk run` | 複数台にコマンドをまとめて実行 |
| `thk play` | プレイブック（YAML の手順）を実行 |
| `thk diff` | 記録した出力を機器間で比較 |
| `thk tui` | ターミナルの中で使う画面 |
| `thk logs` | 過去の実行記録を見る |
| `thk inventory` / `thk creds` | 機器一覧の確認 / パスワードの保存 |

機器の種類は、Cisco IOS / IOS-XE / NX-OS / IOS-XR、Juniper Junos、Arista EOS、Linux を指定できます。そのほか SSH でログインできる機器にも、汎用（generic）として接続できます。Cisco SD-WAN のエッジには vManage 経由で入れます。macOS と Linux で動きます。

---

## Pro でできること

**TerminalHack Pro** は、この無料版に AI エージェント（Claude Code、Codex など）との連携を足す有料アドオンです。

チャットのような画面（Board）で `@claude` 宛てに頼むと、AI が裏側で機器を調べて、結果をスレッドに返します。AI がパスワードに触れることはありません。下は、練習用の機器で実際に頼んだときの画面です。AI が cisco-r2 の Gi0/2 のダウンと BGP の Idle を見つけ、原因の候補を挙げています。

![Pro の Board 画面](docs/images/pro-board.png)

- **AI に頼める**：Board のスレッドで依頼すると、AI が調べて返信します。Claude Code・Codex・Cursor・Gemini CLI などから、MCP 経由で機器を操作することもできます。
- **危ない操作は人が承認**：AI のコマンドもガードレールで判定し、確認が必要なものは承認カードが出ます。
- **AI の利用料を節約**：AI とのやり取りの回数を減らし、機器の出力は共通部分を1回だけ渡します。SD-WAN ルーター3台の調査では、AI に直接頼んだ場合より費用が約半分になりました（実測）。返信ごとにトークン数と費用を表示します。
- **GitHub に記録が残る**：スレッドを閉じると、作業レポートとログが、機器グループごとの GitHub リポジトリに自動で保存されます（パスワードなどは伏せ字にします）。
- **どの画面からでも AI に相談**：画面右下の「AIに相談」から、いま見ている画面について聞けます。

Pro を入れると、この無料版の画面とコマンドに上の機能が加わります（`thk mcp`、`thk board`、`thk publish`、画面の Board / AI / GitHub）。購入後、Pro の非公開リポジトリに GitHub アカウントを招待します。

**👉 購入ページ：[https://terminalhack-store.netlify.app](https://terminalhack-store.netlify.app)**（個人ライセンス・買い切り）

---

## 開発

```bash
uv sync --extra dev
uv run pytest
uv run ruff check src tests
uv run mypy src
```

アドオンは `terminalhack.plugins` エントリーポイントで読み込みます（`src/terminalhack/plugins.py`）。

## ライセンス

無料版は [Apache License 2.0](LICENSE) で公開しています。Copyright (c) 2026 Kohei Yamashita.

有料アドオンの TerminalHack Pro は、この無料版とは別の商用ライセンスです。
