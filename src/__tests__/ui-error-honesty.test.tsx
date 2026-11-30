// 画面の失敗表示・案内の正直化 (K3) を固定するコンポーネントテスト。
// Tauri IPC は vi.mock で差し替え、実コンポーネントを jsdom に描画する。

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render } from "solid-js/web";
import { EmailDetailPanel } from "../ui/Inbox";
import { SecurityDashboard } from "../ui/SecurityDashboard";
import { Onboarding } from "../ui/Onboarding";

const invokeMock = vi.hoisted(() => vi.fn());

vi.mock("@tauri-apps/api/core", () => ({
  invoke: invokeMock,
}));

const buttonWithText = (text: string): HTMLButtonElement => {
  const button = Array.from(document.querySelectorAll("button"))
    .find((b) => b.textContent?.includes(text));
  if (!button) throw new Error(`button not found: ${text}`);
  return button as HTMLButtonElement;
};

const setInputValue = (input: HTMLInputElement, value: string) => {
  input.value = value;
  input.dispatchEvent(new Event("input", { bubbles: true }));
};

const openedEmail = {
  from: "Sender <sender@example.com>",
  subject: "件名",
  auth: "pass",
  bec_verdict: "SAFE",
  bec_score: 0,
  bec_signals: [],
  attachments: [],
  body: {
    srcdoc: "<html><body>本文</body></html>",
    sandbox: "",
    csp: "",
    is_mls: false,
    render_risks: [],
  },
  dlp_findings: [],
  oobv_level: "none",
  oobv_message: "",
  deepfake_advisory: {
    severity: "None",
    affected_attachments: [],
    has_financial_context: false,
    has_urgency: false,
    recommended_action: "None",
  },
  mls_events: [],
  mls_plaintexts: [],
};

const securityDefaults = (cmd: string): Promise<unknown> => {
  switch (cmd) {
    case "ai_model_status":
      return Promise.resolve({
        state: "missing",
        size_bytes: null,
        download_url: null,
        expected_size_bytes: 2_500_000_000,
      });
    case "mls_status":
      return Promise.resolve({ initialized: false, email: null, conversations: 0 });
    case "mls_conversations":
      return Promise.resolve([]);
    case "security_audit_log":
      return Promise.resolve({ entries: [], chain_valid: true });
    default:
      return Promise.reject(`unexpected command: ${cmd}`);
  }
};

describe("K3 画面の失敗表示", () => {
  beforeEach(() => {
    invokeMock.mockReset();
    vi.stubGlobal("confirm", vi.fn(() => true));
  });

  afterEach(() => {
    document.body.innerHTML = "";
    vi.unstubAllGlobals();
  });

  it("本文を開いた状態でもゴミ箱移動の失敗理由を表示する", async () => {
    invokeMock.mockImplementation((cmd: string) => {
      switch (cmd) {
        case "mail_open": return Promise.resolve(openedEmail);
        case "mail_mark_read": return Promise.resolve();
        case "mail_list_attachment_blobs": return Promise.resolve([]);
        case "mail_trash": return Promise.reject("trash backend failure");
        default: return Promise.reject(`unexpected command: ${cmd}`);
      }
    });
    const onClose = vi.fn();
    const onTrashed = vi.fn();
    const dispose = render(() => (
      <EmailDetailPanel
        emailId="mail-1"
        onClose={onClose}
        onTrashed={onTrashed}
        onRead={() => {}}
      />
    ), document.body);

    await vi.waitFor(() => expect(document.querySelector("iframe")).not.toBeNull());
    buttonWithText("ゴミ箱へ").click();

    await vi.waitFor(() => {
      expect(document.body.textContent).toContain(
        "ゴミ箱への移動に失敗しました: trash backend failure"
      );
    });
    expect(onTrashed).not.toHaveBeenCalled();
    expect(onClose).not.toHaveBeenCalled();
    dispose();
  });

  it("モデルダウンロード失敗の理由を表示し、AI アクセス監査の未実装表示も示す", async () => {
    invokeMock.mockImplementation((cmd: string) => {
      if (cmd === "ai_model_download") return Promise.reject("model download denied");
      return securityDefaults(cmd);
    });
    const dispose = render(() => <SecurityDashboard selectedEmailId={null} />, document.body);

    await vi.waitFor(() => {
      expect(document.body.textContent).toContain("AI アクセス単位の監査は製品経路に接続されておらず、取得コマンドも未実装です");
    });
    expect(document.body.textContent).not.toContain("全アクセスをハッシュチェーンで証明");

    const hashInput = document.querySelector<HTMLInputElement>("input[placeholder*='SHA-256']");
    expect(hashInput).not.toBeNull();
    setInputValue(hashInput!, "a".repeat(64));
    buttonWithText("モデルをダウンロード").click();

    await vi.waitFor(() => {
      expect(document.body.textContent).toContain("model download denied");
    });
    dispose();
  });

  it("LLM ロード失敗の理由を表示する", async () => {
    invokeMock.mockImplementation((cmd: string) => {
      if (cmd === "ai_model_status") {
        return Promise.resolve({
          state: "ready",
          size_bytes: 2_500_000_000,
          download_url: null,
          expected_size_bytes: 2_500_000_000,
        });
      }
      if (cmd === "ai_llm_start") return Promise.reject("llm worker failed");
      return securityDefaults(cmd);
    });
    const dispose = render(() => <SecurityDashboard selectedEmailId={null} />, document.body);

    await vi.waitFor(() => buttonWithText("モデルをロード"));
    buttonWithText("モデルをロード").click();

    await vi.waitFor(() => {
      expect(document.body.textContent).toContain("llm worker failed");
    });
    dispose();
  });

  it("MLS 初期化失敗の理由を表示する", async () => {
    invokeMock.mockImplementation((cmd: string) => {
      if (cmd === "mls_init") return Promise.reject("mls store locked");
      return securityDefaults(cmd);
    });
    const dispose = render(() => <SecurityDashboard selectedEmailId={null} />, document.body);

    await vi.waitFor(() => {
      expect(document.querySelector("input[placeholder='あなたのメールアドレス']")).not.toBeNull();
    });
    const input = document.querySelector<HTMLInputElement>("input[placeholder='あなたのメールアドレス']")!;
    setInputValue(input, "user@example.com");
    buttonWithText("有効化").click();

    await vi.waitFor(() => {
      expect(document.body.textContent).toContain("mls store locked");
    });
    dispose();
  });

  it("KeyPackage 表示失敗の理由を表示する", async () => {
    invokeMock.mockImplementation((cmd: string) => {
      if (cmd === "mls_status") {
        return Promise.resolve({ initialized: true, email: "user@example.com", conversations: 0 });
      }
      if (cmd === "mls_key_package") return Promise.reject("key package unavailable");
      return securityDefaults(cmd);
    });
    const dispose = render(() => <SecurityDashboard selectedEmailId={null} />, document.body);

    await vi.waitFor(() => buttonWithText("この端末の KeyPackage を表示"));
    buttonWithText("この端末の KeyPackage を表示").click();

    await vi.waitFor(() => {
      expect(document.body.textContent).toContain("key package unavailable");
    });
    dispose();
  });
});

describe("K3 オンボーディングのスキップ保存", () => {
  beforeEach(() => {
    invokeMock.mockReset();
  });

  afterEach(() => {
    document.body.innerHTML = "";
  });

  it("「後で設定する」は設定保存に成功してから完了する", async () => {
    invokeMock.mockResolvedValue(undefined);
    const onComplete = vi.fn();
    const dispose = render(() => <Onboarding onComplete={onComplete} />, document.body);

    buttonWithText("後で設定する").click();

    await vi.waitFor(() => expect(onComplete).toHaveBeenCalledTimes(1));
    expect(invokeMock).toHaveBeenCalledWith("settings_save_onboarding");
    dispose();
  });

  it("スキップ保存に失敗したら完了せず理由を表示する", async () => {
    invokeMock.mockRejectedValue("history db unavailable");
    const onComplete = vi.fn();
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    const dispose = render(() => <Onboarding onComplete={onComplete} />, document.body);

    buttonWithText("後で設定する").click();

    await vi.waitFor(() => {
      expect(document.body.textContent).toContain("history db unavailable");
    });
    expect(onComplete).not.toHaveBeenCalled();
    warn.mockRestore();
    dispose();
  });
});
