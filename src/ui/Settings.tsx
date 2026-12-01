// src/ui/Settings.tsx
//
// 設定画面。第1段では表示言語の切替のみを提供する。
// 言語は localStorage に保存し、保存済み設定 > OS 言語 > 英語の順で判定する。

import { createSignal, Show } from "solid-js";
import { currentLocale, setLocale, t, type Locale } from "../i18n";

export const Settings = () => {
  const [saveState, setSaveState] = createSignal<"idle" | "saved" | "failed">("idle");

  const changeLanguage = (next: Locale) => {
    if (next === currentLocale()) return;
    setSaveState(setLocale(next) ? "saved" : "failed");
  };

  return (
    <div style={{
      height: "100vh",
      overflow: "auto",
      background: "#0A0E14",
      color: "#F5F7FA",
      padding: "28px",
      "font-family": "-apple-system, 'Hiragino Sans', 'Noto Sans JP', sans-serif",
    }}>
      <h1 style={{ "font-size": "20px", "font-weight": "600", "margin-bottom": "20px" }}>
        {t("settings.title")}
      </h1>

      <section style={{
        "max-width": "560px",
        padding: "18px",
        background: "#0D1219",
        border: "1px solid #1F2833",
        "border-radius": "10px",
      }} aria-labelledby="language-settings-heading">
        <h2 id="language-settings-heading" style={{
          "font-size": "15px", "font-weight": "600", "margin-bottom": "8px",
        }}>
          {t("settings.languageTitle")}
        </h2>
        <p style={{
          "font-size": "12px", color: "#8B96A5", "line-height": "1.6",
          "margin-bottom": "14px",
        }}>
          {t("settings.languageDescription")}
        </p>

        <div style={{ display: "flex", gap: "10px" }} role="radiogroup" aria-label={t("settings.languageTitle")}>
          {(["ja", "en"] as Locale[]).map((lang) => (
            <button
              type="button"
              role="radio"
              aria-checked={currentLocale() === lang}
              onClick={() => changeLanguage(lang)}
              style={{
                padding: "8px 14px",
                "border-radius": "8px",
                border: currentLocale() === lang ? "1px solid #00C4CC" : "1px solid #2A3441",
                background: currentLocale() === lang ? "#00C4CC18" : "#12181F",
                color: currentLocale() === lang ? "#00C4CC" : "#D0D5DD",
                "font-size": "13px",
                cursor: "pointer",
              }}
            >
              {lang === "ja" ? t("settings.languageJapanese") : t("settings.languageEnglish")}
            </button>
          ))}
        </div>

        <Show when={saveState() !== "idle"}>
          <div style={{
            "margin-top": "12px",
            "font-size": "12px",
            color: saveState() === "saved" ? "#00B368" : "#FF6B70",
          }} role="status">
            {saveState() === "saved" ? t("settings.languageSaved") : t("settings.languageSaveFailed")}
          </div>
        </Show>
      </section>
    </div>
  );
};
