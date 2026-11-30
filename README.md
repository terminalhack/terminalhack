# TerminalHack

複数のネットワーク機器・サーバーに SSH でまとめてコマンドを実行し、結果を比べて記録する、ローカル実行の運用ツールです。Web GUI・CLI・TUI が同じインベントリと SSH 実行基盤を使います。

このリポジトリは **無料版(Free)** です。AI 連携は有料アドオン **TerminalHack Pro** で追加できます([Pro](#pro))。

## 無料版でできること

- **SSH 一括実行**:複数台への並列実行、ライブ出力、YAML プレイブック。CLI(`thk run` / `thk play`)、TUI(`thk tui`)、Web(`thk web`)。
- **接続**:SSH agent・鍵・OS keyring に保存したパスワード、踏み台、Cisco SD-WAN vManage 経由のエッジ接続。
- **インベントリ**:YAML のグループ・タグ・セレクタ、Web からの編集と import / export。
- **記録と比較**:セッションログの保存、過去セッションの閲覧、機器間の出力差分(`thk diff` / Web の Diff)。
- **ガードレール**:危険なコマンドの判定ルールと、Web でのルールテスト。

## 起動する

```bash
uv tool install "terminalhack @ git+https://github.com/terminalhack/terminalhack.git"
thk web
```

ブラウザで表示された URL を開きます。最初はサンプルのインベントリが作られます。CLI だけで使う場合は `thk --help` を参照してください。

## Pro

**TerminalHack Pro** は、この無料版に AI エージェント連携を追加する有料アドオンです。

- **MCP ゲートウェイ**:Claude Code・Codex・Cursor・Gemini CLI などから、パスワードを渡さずに機器を操作。危険なコマンドは止まり、確認が必要なものは人の承認待ちになります。
- **Board(Cookout)**:スレッドに `@claude` と書くと、AI が裏側で調べて返信します。
- **トークン節約**:往復の削減とコマンドごとの差分圧縮。SD-WAN ルーター 3 台の調査で、AI に直接頼むより費用が約半分になりました(実測)。返信ごとにトークン数と費用を表示します。
- **GitHub への自動記録**:スレッドを閉じると、作業レポートとログが機器グループごとのリポジトリに残ります(秘密情報はマスク)。
- **「AIに相談」パネル**:どの画面からでも、その画面について AI に聞けます。

Pro を入れると、無料版の画面とコマンドに上の機能が加わります(`thk mcp`、`thk board`、`thk publish`、Web の Board / AI / GitHub 画面)。購入後、Pro の非公開リポジトリに GitHub アカウントを招待します。

## 開発と検証

```bash
uv sync --extra dev
uv run pytest
uv run ruff check src tests
uv run mypy src
```

アドオンは `terminalhack.plugins` エントリーポイントで読み込まれます(`src/terminalhack/plugins.py`)。

## ライセンス

無料版は [Apache License 2.0](LICENSE) で公開しています。Copyright (c) 2026 Kohei Yamashita.

有料アドオンの TerminalHack Pro は、この無料版とは別の商用ライセンスです。
