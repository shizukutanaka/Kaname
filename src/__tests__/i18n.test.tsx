// 第1段 i18n 基盤の単体テスト。
// ロケール読み込み・言語判定・en/ja のキー集合一致・実表示切替を固定する。

import { describe, it, expect, afterEach } from "vitest";
import { render } from "solid-js/web";
import {
  currentLocale,
  isMessageKey,
  messages,
  normalizeLocale,
  resolveLocale,
  setLocale,
  t,
  translateBackendKey,
  LOCALE_STORAGE_KEY,
} from "../i18n";
import { Settings } from "../ui/Settings";
import { OobvCeremony } from "../ui/OobvCeremony";

afterEach(() => {
  setLocale("ja");
  document.body.innerHTML = "";
});

describe("ロケールカタログ", () => {
  it("en/ja のキー集合が一致する", () => {
    const enKeys = Object.keys(messages.en).sort();
    const jaKeys = Object.keys(messages.ja).sort();
    expect(enKeys).toEqual(jaKeys);
  });

  it("すべての値が文字列として読み込める", () => {
    for (const key of Object.keys(messages.en) as (keyof typeof messages.en)[]) {
      expect(typeof messages.en[key]).toBe("string");
      expect(typeof messages.ja[key]).toBe("string");
    }
  });

  it("バックエンドの OOBV キーがカタログに存在する", () => {
    for (const key of [
      "oobv.result.verified",
      "oobv.result.mismatch",
      "oobv.result.expired",
      "oobv.result.pending",
      "oobv.result.locked",
      "oobv.recommend.none",
      "oobv.recommend.optional",
      "oobv.recommend.strong",
    ]) {
      expect(isMessageKey(key)).toBe(true);
    }
  });
});

describe("言語判定", () => {
  it("BCP 47 言語タグを正規化する", () => {
    expect(normalizeLocale("ja")).toBe("ja");
    expect(normalizeLocale("ja-JP")).toBe("ja");
    expect(normalizeLocale("EN_us")).toBe("en");
    expect(normalizeLocale("fr-FR")).toBeNull();
    expect(normalizeLocale(null)).toBeNull();
  });

  it("保存済み設定を OS 言語より優先する", () => {
    expect(resolveLocale("ja", ["en-US", "en"])).toBe("ja");
    expect(resolveLocale("en", ["ja-JP"])).toBe("en");
  });

  it("保存済み設定がなければ最初の対応 OS 言語を使う", () => {
    expect(resolveLocale(null, ["fr-FR", "ja-JP"])).toBe("ja");
    expect(resolveLocale(undefined, ["en-US"])).toBe("en");
  });

  it("未対応言語だけなら英語に倒す", () => {
    expect(resolveLocale(null, ["fr-FR", "de-DE"])).toBe("en");
    expect(resolveLocale(null, [])).toBe("en");
  });
});

describe("文言取得と切替", () => {
  it("ja/en で文言が変わり、変数を埋め込める", () => {
    setLocale("ja");
    expect(t("inbox.statusBecAlerts", { count: 2 })).toBe("警戒メール 2 件");
    setLocale("en");
    expect(t("inbox.statusBecAlerts", { count: 2 })).toBe("2 alert messages");
  });

  it("setLocale は保存済み設定と html lang を更新する", () => {
    expect(setLocale("en")).toBe(true);
    expect(currentLocale()).toBe("en");
    expect(localStorage.getItem(LOCALE_STORAGE_KEY)).toBe("en");
    expect(document.documentElement.lang).toBe("en");
  });

  it("バックエンドキーを既知なら翻訳し、未知なら null を返す", () => {
    setLocale("ja");
    expect(translateBackendKey("oobv.result.verified")).toBe("✓ 本人確認が取れました");
    expect(translateBackendKey("unknown.key")).toBeNull();
  });
});

describe("設定画面の言語切替", () => {
  it("日本語から英語へ切り替えると表示が実際に変わる", async () => {
    setLocale("ja");
    const dispose = render(() => <Settings />, document.body);
    expect(document.body.textContent).toContain("設定");
    expect(document.body.textContent).toContain("表示言語");

    const english = Array.from(document.querySelectorAll("button"))
      .find((b) => b.textContent === "English") as HTMLButtonElement;
    english.click();

    expect(document.body.textContent).toContain("Settings");
    expect(document.body.textContent).toContain("Display language");
    expect(document.body.textContent).not.toContain("表示言語");
    expect(document.documentElement.lang).toBe("en");

    const japanese = Array.from(document.querySelectorAll("button"))
      .find((b) => b.textContent === "日本語") as HTMLButtonElement;
    japanese.click();
    expect(document.body.textContent).toContain("設定");
    expect(document.documentElement.lang).toBe("ja");
    dispose();
  });
});

describe("Rust バックエンド由来の i18n キー", () => {
  it("OpenedEmail の oobv_message_key をロケール切替に追随して表示する", () => {
    setLocale("ja");
    const dispose = render(() => (
      <OobvCeremony
        level="strong"
        message="backend fallback"
        messageKey="oobv.recommend.strong"
        emailId="m-1"
        sender="sender@example.com"
      />
    ), document.body);
    expect(document.body.textContent).toContain(
      "送金・認証情報・重要な意思決定に関わる内容です。返信の前に、電話などメール以外の手段で送信者に必ず確認してください。",
    );

    setLocale("en");
    expect(document.body.textContent).toContain(
      "This concerns money, credentials, or an important decision.",
    );
    expect(document.body.textContent).not.toContain("backend fallback");
    dispose();
  });

  it("キーがない backend メッセージは文言を変えず表示する", () => {
    setLocale("en");
    const dispose = render(() => (
      <OobvCeremony
        level="strong"
        message="backend-specific message"
        emailId="m-1"
        sender="sender@example.com"
      />
    ), document.body);
    expect(document.body.textContent).toContain("backend-specific message");
    dispose();
  });
});

