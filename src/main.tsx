// src/main.tsx
//
// Kaname フロントエンド エントリポイント
//
// 全コンポーネントを統合するルーター。
// Tauri の invoke コマンドとリアルタイムイベントを接続。
//
// アーキテクチャ:
//   main.tsx → Inbox (mail_fetch / mail_search でバックエンドに実接続)
//            → SecurityDashboard (BEC/DLP/AI監査)
//
// 注: 受信トレイは以前 KanameDesign を描画していたが、同コンポーネントは
// 自身のコメントが認めるとおり invoke を一切呼ばないモック専用だった。
// 実際に mail_fetch / mail_search / bec_get_score を呼ぶ Inbox はどこからも
// import されておらず死蔵していたため、両者を入れ替える。

import { render } from "solid-js/web";
import { onMount, createSignal, Show } from "solid-js";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";

// ── コンポーネントインポート ──
import { Inbox }               from "./ui/Inbox";
import { Compose }             from "./ui/Compose";
import { SecurityDashboard }   from "./ui/SecurityDashboard";
import { EmlImport }           from "./ui/EmlImport";
import { MailConnect }         from "./ui/MailConnect";
import { Onboarding }          from "./ui/Onboarding";
import { Settings }            from "./ui/Settings";
import { t }                   from "./i18n";

// ── 型定義 ──

type View =
  | "inbox"
  | "security"
  // ローカル .eml を実際のパイプラインに通す画面 (実メールの唯一の入口)
  // JMAP サーバへ接続して実際にメールを受信する画面
  | "connect"
  | "compose"
  | "eml_import"
  | "settings";

interface AppState {
  initialized:    boolean;
  selectedEmailId: string | null;
  activeView:     View;
  becAlertCount:  number;
}

// ── グローバルエラーハウンダリ ──

window.addEventListener("unhandledrejection", (e) => {
  console.error("[Kaname] Unhandled Promise rejection:", e.reason);
  // 本番: Tauri コマンドでクラッシュレポートを送信
  invoke("log_error", { message: String(e.reason) }).catch(() => {});
});

window.onerror = (msg, src, line, _col, err) => {
  console.error("[Kaname] Global error:", msg, err);
  invoke("log_error", { message: `${msg} @ ${src}:${line}` }).catch(() => {});
  return false;
};

// ── メインアプリコンポーネント ──

const App = () => {
  const [state, setState] = createSignal<AppState>({
    initialized:     false,
    selectedEmailId: null,
    activeView:      "inbox",
    becAlertCount:   0,
  });

  const [initError, setInitError] = createSignal<string | null>(null);
  // 初回起動ならオンボーディングを表示する。判定は Store の設定値
  // (settings_is_onboarded)。Store が開けなかった場合は false になり
  // 画面を出す側に倒れるが、保存も失敗するため毎回表示される。
  // これは「保存できないのに保存したふりをする」より正直な挙動である。
  const [needsOnboarding, setNeedsOnboarding] = createSignal(false);

  // ── 起動シーケンス ──
  onMount(async () => {
    try {
      // 1. 履歴データベースを既定の場所に開く。
      //    以前は history_open がどの UI からも呼ばれておらず、永続化・検索・
      //    送信者履歴がすべて無言で無効だった。失敗は致命的ではないので
      //    ログに残して続行する (解析・受信はDBなしでも動く)。
      await invoke<string>("history_open_default").catch(e =>
        console.warn("[Kaname] 履歴DBを開けません (永続化・検索は無効):", e));
      const onboarded = await invoke<boolean>("settings_is_onboarded").catch(() => false);
      setNeedsOnboarding(!onboarded);

      // 2. バックエンド疎通プローブ (結果は表示しない — 実状態は
      //    サイドバーのポスチャー表示に委ねる。IPC 健全性の起動時確認)
      await invoke<{ ok: boolean; version: string }>("health_check").catch(() => {});

      // 3. 初期状態ロード (BEC 警戒件数 — サイドバーの警戒バッジに表示)
      const summary = await invoke<{
        unread: number;
        bec_alerts: number;
      }>("mail_get_summary").catch(() => ({ unread: 0, bec_alerts: 0 }));

      setState(s => ({
        ...s,
        initialized:   true,
        becAlertCount: summary.bec_alerts,
      }));

      // 3. リアルタイムイベント購読
      // mail_fetch / mail_mark_read / mail_trash 成功時に src-tauri が
      // 実集計値を発行する (発行側が無いイベントは購読しても二度と来ない)。
      await listen<{ unread: number; bec: number }>("mail:summary_updated", (event) => {
        setState(s => ({ ...s, becAlertCount: event.payload.bec }));
      });

      // トレイメニューの emit をビュー遷移に接続
      // (受信側が無ければクリックしても何も起きないデッドコントロールになる)
      await listen("menu:compose", () => {
        setState(s => ({ ...s, activeView: "compose" }));
      });
      await listen("menu:security", () => {
        setState(s => ({ ...s, activeView: "security" }));
      });

    } catch (err) {
      setInitError(String(err));
      setState(s => ({ ...s, initialized: true }));
    }
  });

  // ── ローディング ──
  const Loading = () => (
    <div style={{
      height: "100vh",
      display: "flex",
      "flex-direction": "column",
      "align-items": "center",
      "justify-content": "center",
      background: "#080C11",
      color: "rgba(255,255,255,.4)",
      gap: "16px",
      "font-family": "-apple-system, 'Hiragino Sans', system-ui, sans-serif",
    }}>
      <div style={{
        width: "48px", height: "48px",
        background: "linear-gradient(135deg, #00C4CC, #005C62)",
        "border-radius": "12px",
        display: "flex", "align-items": "center", "justify-content": "center",
        "font-size": "24px", "font-weight": "700", color: "#001A1B",
        animation: "pulse 1.5s ease-in-out infinite",
      }}>
        要
      </div>
      <div style={{ "font-size": "13px" }}>{t("app.loading")}</div>
      <style>{`@keyframes pulse { 0%,100%{opacity:1} 50%{opacity:.3} }`}</style>
    </div>
  );

  // ── エラー状態 ──
  const ErrorState = (props: { message: string }) => (
    <div style={{
      height: "100vh",
      display: "flex",
      "flex-direction": "column",
      "align-items": "center",
      "justify-content": "center",
      background: "#080C11",
      color: "rgba(255,255,255,.6)",
      gap: "12px",
      "font-family": "-apple-system, 'Hiragino Sans', system-ui, sans-serif",
    }}>
      <div style={{ "font-size": "32px" }}>⚠</div>
      <div style={{ "font-size": "15px", "font-weight": "500" }}>{t("app.errorTitle")}</div>
      <div style={{
        "font-size": "12px",
        "font-family": "monospace",
        color: "rgba(255,100,100,.7)",
        "max-width": "400px",
        "text-align": "center",
        "line-height": "1.5",
      }}>
        {props.message}
      </div>
      <button
        onClick={() => location.reload()}
        style={{
          padding: "8px 20px",
          background: "rgba(0,196,204,.15)",
          border: "0.5px solid rgba(0,196,204,.3)",
          "border-radius": "9999px",
          color: "#00C4CC",
          "font-size": "13px",
          cursor: "pointer",
          "margin-top": "8px",
        }}
      >
        {t("app.restart")}
      </button>
    </div>
  );

  // ── ナビゲーションバー (デモ用ビュー切り替え) ──
  const NavBar = () => (
    <div style={{
      position: "fixed",
      bottom: "0",
      left: "0",
      right: "0",
      height: "44px",
      background: "rgba(8,12,17,.95)",
      "backdrop-filter": "blur(20px)",
      "border-top": "0.5px solid rgba(255,255,255,.07)",
      display: "flex",
      "align-items": "center",
      "justify-content": "center",
      gap: "4px",
      "z-index": "9999",
    }} role="navigation" aria-label={t("nav.ariaMain")}>
      {(["inbox", "compose", "connect", "security", "eml_import", "settings"] as View[]).map(v => (
        <button
          onClick={() => setState(s => ({ ...s, activeView: v }))}
          style={{
            padding: "5px 14px",
            background: state().activeView === v
              ? "rgba(0,196,204,.15)"
              : "transparent",
            border: state().activeView === v
              ? "0.5px solid rgba(0,196,204,.3)"
              : "none",
            "border-radius": "9999px",
            color: state().activeView === v
              ? "#00C4CC"
              : "rgba(255,255,255,.55)",
            "font-size": "11px",
            cursor: "pointer",
          }}
        >
          {{ inbox:t("nav.inbox"), compose:t("nav.compose"), connect:t("nav.connect"), security:t("nav.security"), eml_import:t("nav.emlImport"), settings:t("nav.settings") }[v]}
        </button>
      ))}
    </div>
  );

  return (
    <Show
      when={state().initialized}
      fallback={<Loading />}
    >
      <Show
        when={!initError()}
        fallback={<ErrorState message={initError()!} />}
      >
        <Show when={needsOnboarding()}>
          <Onboarding onComplete={() => setNeedsOnboarding(false)} />
        </Show>
        <div style={{ "padding-bottom": "44px" }} hidden={needsOnboarding()} role="main">
          <Show when={state().activeView === "inbox"}>
            <Inbox becAlerts={state().becAlertCount} />
          </Show>
          <Show when={state().activeView === "security"}>
            <SecurityDashboard selectedEmailId={state().selectedEmailId} />
          </Show>
          <Show when={state().activeView === "compose"}>
            <Compose
              onClose={() => setState(s => ({ ...s, activeView: "inbox" }))}
              onSent={()  => setState(s => ({ ...s, activeView: "inbox" }))}
            />
          </Show>
          <Show when={state().activeView === "connect"}>
            <MailConnect />
          </Show>
          <Show when={state().activeView === "eml_import"}>
            <EmlImport />
          </Show>
          <Show when={state().activeView === "settings"}>
            <Settings />
          </Show>
          <NavBar />
        </div>
      </Show>
    </Show>
  );
};

// ── DOM マウント ──
const root = document.getElementById("root");
if (!root) {
  throw new Error("#root 要素が見つかりません");
}
render(() => <App />, root);
