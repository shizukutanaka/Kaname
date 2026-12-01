// src/i18n/index.ts
//
// 第1段 i18n 基盤。外部依存を増やさず、Vite がバンドルする JSON カタログと
// Solid の signal でロケール切替を即時反映する。
//
// 言語判定の優先順位: 保存済み設定 > OS/ブラウザの言語 > 英語。

import { createSignal } from "solid-js";
import enMessagesJson from "./locales/en.json";
import jaMessagesJson from "./locales/ja.json";

export const SUPPORTED_LOCALES = ["en", "ja"] as const;
export type Locale = (typeof SUPPORTED_LOCALES)[number];
export type MessageKey = keyof typeof jaMessagesJson;

// en が ja のキーを欠いていたら型エラーにする。逆方向の余分キーは
// 実行時テスト (en/ja のキー集合一致) で検出する。
const enMessages: Record<MessageKey, string> = enMessagesJson;
const jaMessages: Record<MessageKey, string> = jaMessagesJson;

export const messages: Record<Locale, Record<MessageKey, string>> = {
  en: enMessages,
  ja: jaMessages,
};

export const LOCALE_STORAGE_KEY = "kaname.locale";

/** BCP 47 風の言語タグを、現在サポートするロケールへ正規化する。 */
export function normalizeLocale(raw: string | null | undefined): Locale | null {
  if (!raw) return null;
  const primary = raw.trim().toLowerCase().replace(/_/g, "-").split("-")[0];
  return primary === "en" || primary === "ja" ? primary : null;
}

/**
 * ロケールを決定する。優先順位は保存済み設定 > OS の言語 > 英語。
 * 未対応言語は次の候補へ進み、どれも対応していなければ英語に倒す。
 */
export function resolveLocale(
  saved: string | null | undefined,
  systemLanguages: readonly (string | null | undefined)[],
): Locale {
  const savedLocale = normalizeLocale(saved);
  if (savedLocale) return savedLocale;
  for (const lang of systemLanguages) {
    const systemLocale = normalizeLocale(lang);
    if (systemLocale) return systemLocale;
  }
  return "en";
}

function readSavedLocale(): string | null {
  try {
    return globalThis.localStorage?.getItem(LOCALE_STORAGE_KEY) ?? null;
  } catch {
    return null;
  }
}

function systemLanguages(): readonly string[] {
  if (typeof navigator === "undefined") return [];
  return navigator.languages?.length ? navigator.languages : [navigator.language];
}

function applyDocumentLocale(next: Locale) {
  if (typeof document !== "undefined") {
    document.documentElement.lang = next;
  }
}

const [localeSignal, setLocaleSignal] = createSignal(
  resolveLocale(readSavedLocale(), systemLanguages()),
);
applyDocumentLocale(localeSignal());

/** 現在のロケール。Solid の追跡スコープ内で読むと切替時に再描画される。 */
export const currentLocale = localeSignal;

/**
 * ロケールを切り替え、localStorage に保存する。
 * 戻り値は永続化の成否。保存に失敗しても現在のプロセス内では切り替える。
 */
export function setLocale(next: Locale): boolean {
  setLocaleSignal(next);
  applyDocumentLocale(next);
  try {
    globalThis.localStorage?.setItem(LOCALE_STORAGE_KEY, next);
    return true;
  } catch {
    return false;
  }
}

/** メッセージキーかどうかを実行時に判定する (バックエンド返却キー用)。 */
export function isMessageKey(key: string): key is MessageKey {
  return Object.prototype.hasOwnProperty.call(messages.en, key);
}

/**
 * キーに対応する文言を返す。`{{name}}` 形式の変数を置換する。
 * カタログの完全一致はテストで担保し、万一の欠損時は英語、その次にキー自体へ倒す。
 */
export function t(key: MessageKey, params: Record<string, string | number> = {}): string {
  const template = messages[currentLocale()][key] ?? messages.en[key] ?? key;
  return template.replace(/\{\{([A-Za-z0-9_]+)\}\}/g, (_m, name: string) =>
    params[name] === undefined ? "" : String(params[name]),
  );
}

/** バックエンドが返す i18n キーを、既知なら訳文へ変換する。 */
export function translateBackendKey(key: string): string | null {
  return isMessageKey(key) ? t(key) : null;
}
