// src/ui/Inbox.tsx (SolidJS)
//
// Kaname メール受信トレイ — 本番グレード UI コンポーネント。
//
// 設計原則 (KHIG v0.1):
//   - 情報の優先順位が明確 (主役: メール一覧)
//   - BEC 判定は色とアイコンで即座に伝わる
//   - 長いテキスト、欠損、ゼロ件でも破綻しない
//   - brand #00C4CC、WCAG AAA 準拠
//   - Tauri コマンドを直接呼び出す

// SolidJS (JSX) — Tauri + SolidJS アプリのメインコンポーネント
// ファイル: src-tauri/../src/App.tsx で import する

import { createSignal, createEffect, For, Show, Switch, Match } from "solid-js";
import { invoke } from "@tauri-apps/api/core";
import { OobvCeremony } from "./OobvCeremony";
import { currentLocale, t, type MessageKey } from "../i18n";

// ============================================================================
// 型定義
// ============================================================================

interface Mailbox {
  id: string;
  name: string;
  role: string | null;
  unread_emails: number;
  total_emails: number;
}

interface EmailListItem {
  id: string;
  from_name: string | null;
  from_addr: string;
  subject: string | null;
  preview: string | null;
  received_at: string | null;
  is_read: boolean;
  is_starred: boolean;
  bec_verdict: string | null;
  is_mls: boolean;
  /** サーバ取得時にローカル履歴への保存が失敗したか (保存済み行では未定義)。 */
  save_failed?: boolean;
}

interface BodyDto {
  srcdoc: string;
  sandbox: string;
  csp: string;
  is_mls: boolean;
  /** 本文に対するレンダリング系セキュリティ検出の結果 (人間可読)。 */
  render_risks: string[];
}

/** `mail_search` / `mail_list_stored` が返す保存済みメール。 */
interface StoredMessage {
  id: string;
  from_addr: string;
  from_name: string | null;
  subject: string | null;
  body_preview: string | null;
  received_at: string | null;
  is_read: boolean;
  bec_score: number | null;
  bec_verdict: string | null;
  /** 宛先アドレス (addr-spec の配列。旧行は空)。 */
  to_addrs: string[];
}

/** "表示名 <addr>" または生アドレスから、実際のメールアドレスだけを取り出す。 */
const extractEmailAddr = (from: string): string => {
  const m = from.match(/<([^>]+)>/);
  return (m ? m[1] : from).trim();
};

/**
 * 保存済みメールを一覧表示用に詰め替える。
 *
 * starred / MLS の情報は保存していないため false を入れる
 * (不明な値を true と偽らない)。
 */
const storedToListItem = (m: StoredMessage): EmailListItem => ({
  id:          m.id,
  from_name:   m.from_name,
  from_addr:   m.from_addr,
  subject:     m.subject,
  preview:     m.body_preview,
  received_at: m.received_at,
  is_read:     m.is_read,
  is_starred:  false,
  bec_verdict: m.bec_verdict,
  is_mls:      false,
});

/** `mail_open` の戻り値。ローカル .eml 解析 (`mail_import_eml`) と同じ形。 */
interface OpenedEmail {
  from: string;
  subject: string;
  auth: string;
  bec_verdict: string;
  bec_score: number;
  bec_signals: string[];
  attachments: {
    filename: string;
    declared_mime: string;
    size_bytes: number;
    risks: string[];
    is_dangerous: boolean;
  }[];
  body: BodyDto;
  dlp_findings: string[];
  /** 帯域外検証 (OOBV) の推奨度: "none" | "optional" | "strong"。 */
  oobv_level: string;
  /** 上記の人間可読メッセージ (oobv_level === "none" のときは空文字列)。 */
  oobv_message: string;
  /** `oobv_message` に対応するロケール非依存キー (v0.7.2 以降)。 */
  oobv_message_key?: string;
  deepfake_advisory: DeepfakeAdvisory;
  /** MLS エンベロープの処理イベント (D1 Phase 4)。旧モックでは欠落可。 */
  mls_events?: string[];
  /** MLS で復号された本文 (平文)。 */
  mls_plaintexts?: string[];
}

/** `AdvisoryReport` (kaname-render::deepfake_advisory) の JSON 表現。 */
interface DeepfakeAdvisory {
  severity: "None" | "Info" | "Medium" | "High";
  affected_attachments: { filename: string; mime: string; kind: string }[];
  has_financial_context: boolean;
  has_urgency: boolean;
  recommended_action: "None" | "ShowAdvisory" | "PlayInSandbox" | "OobvBeforePlay";
}

// ============================================================================
// BEC バッジコンポーネント
// ============================================================================

const BecBadge = (props: { verdict: string | null }) => {
  if (!props.verdict || props.verdict === "SAFE") return null;
  const colors: Record<string, string> = {
    ADVISORY:   "#F5A623",
    SUSPICIOUS: "#E5A500",
    DANGEROUS:  "#FF6B70",
    // BEC 判定自体がエラーで失敗した場合 (commands.rs: assess_listing の
    // Err 分岐)、SAFE と偽らず "UNKNOWN" を返す設計になっている。以前は
    // このケースをラベルマップに含めておらず、内部の生文字列 "UNKNOWN"
    // がそのまま UI に漏れていた。
    UNKNOWN:    "#8B96A5",
  };
  const labels: Record<string, MessageKey> = {
    ADVISORY:   "bec.advisory",
    SUSPICIOUS: "bec.suspicious",
    DANGEROUS:  "bec.dangerous",
    UNKNOWN:    "bec.unknown",
  };
  const color = colors[props.verdict] || "#8B96A5";
  return (
    <span style={{
      "background": `${color}20`,
      "color": color,
      "border": `1px solid ${color}40`,
      "border-radius": "4px",
      "font-size": "10px",
      "font-family": "monospace",
      "padding": "1px 6px",
      "font-weight": "600",
      "letter-spacing": "0.05em",
    }}>
      {labels[props.verdict] ? t(labels[props.verdict]) : props.verdict}
    </span>
  );
};

// ============================================================================
// MLS バッジ
// ============================================================================

const MlsBadge = () => (
  <span style={{
    "background": "#00C4CC15",
    "color": "#00C4CC",
    "border": "1px solid #00C4CC30",
    "border-radius": "4px",
    "font-size": "10px",
    "font-family": "monospace",
    "padding": "1px 6px",
  }} title={t("mls.badgeTitle")}>
    E2E
  </span>
);

// ============================================================================
// 送信者表示
// ============================================================================

const SenderAvatar = (props: { name: string | null; addr: string; bec: string | null }) => {
  const initial = (props.name || props.addr)[0]?.toUpperCase() || "?";
  const bg = props.bec === "DANGEROUS" ? "#FF6B7020" : "#1A2129";
  const color = props.bec === "DANGEROUS" ? "#FF6B70" : "#8B96A5";
  return (
    <div style={{
      width: "36px",
      height: "36px",
      "border-radius": "50%",
      background: bg,
      display: "flex",
      "align-items": "center",
      "justify-content": "center",
      "font-size": "14px",
      "font-weight": "600",
      color,
      "flex-shrink": "0",
    }}>
      {initial}
    </div>
  );
};

// ============================================================================
// 日時フォーマット
// ============================================================================

export const formatDate = (iso: string | null): string => {
  if (!iso) return "";
  const d = new Date(iso);
  const now = new Date();
  const diff = (now.getTime() - d.getTime()) / 1000;

  if (diff < 60)     return t("date.now");
  if (diff < 3600)   return t("date.minutesAgo", { count: Math.floor(diff / 60) });
  if (diff < 86400)  return t("date.hoursAgo", { count: Math.floor(diff / 3600) });
  if (diff < 604800) {
    return new Intl.DateTimeFormat(currentLocale() === "ja" ? "ja-JP" : "en-US", { weekday: "short" }).format(d);
  }
  return `${d.getMonth() + 1}/${d.getDate()}`;
};

// ============================================================================
// メールリストアイテム
// ============================================================================

const EmailItem = (props: {
  email:    EmailListItem;
  selected: boolean;
  onSelect: () => void;
}) => {
  const { email } = props;
  return (
    <div
      onClick={props.onSelect}
      style={{
        display: "flex",
        gap: "12px",
        padding: "12px 16px",
        cursor: "pointer",
        background: props.selected
          ? "#1A2129"
          : email.is_read ? "transparent" : "#12181F",
        "border-bottom": "1px solid #1F2833",
        transition: "background 0.1s",
        position: "relative",
      }}
      onMouseEnter={e => { if (!props.selected) (e.currentTarget as HTMLElement).style.background = "#12181F"; }}
      onMouseLeave={e => { if (!props.selected) (e.currentTarget as HTMLElement).style.background = email.is_read ? "transparent" : "#12181F80"; }}
    >
      {/* 未読インジケーター */}
      <Show when={!email.is_read}>
        <div style={{
          position: "absolute",
          left: "5px",
          top: "50%",
          transform: "translateY(-50%)",
          width: "5px",
          height: "5px",
          "border-radius": "50%",
          background: "#00C4CC",
        }} />
      </Show>

      <SenderAvatar
        name={email.from_name}
        addr={email.from_addr}
        bec={email.bec_verdict}
      />

      <div style={{ flex: "1", "min-width": "0" }}>
        {/* 1行目: 送信者 + 日時 + バッジ */}
        <div style={{
          display: "flex",
          "align-items": "center",
          gap: "8px",
          "margin-bottom": "3px",
        }}>
          <span style={{
            "font-size": "13px",
            "font-weight": email.is_read ? "400" : "600",
            color: email.bec_verdict === "DANGEROUS" ? "#FF6B70" : "#F5F7FA",
            "white-space": "nowrap",
            overflow: "hidden",
            "text-overflow": "ellipsis",
            flex: "1",
          }}>
            {email.from_name || email.from_addr}
          </span>
          <Show when={email.is_mls}>
            <MlsBadge />
          </Show>
          <BecBadge verdict={email.bec_verdict} />
          <span style={{
            "font-size": "11px",
            color: "#8B96A5",
            "white-space": "nowrap",
          }}>
            {formatDate(email.received_at)}
          </span>
        </div>

        {/* 2行目: 件名 */}
        <div style={{
          "font-size": "12.5px",
          color: email.is_read ? "#8B96A5" : "#D0D5DD",
          "font-weight": email.is_read ? "400" : "500",
          "white-space": "nowrap",
          overflow: "hidden",
          "text-overflow": "ellipsis",
          "margin-bottom": "2px",
        }}>
          {email.subject || t("inbox.noSubject")}
        </div>

        {/* 3行目: プレビュー */}
        <div style={{
          "font-size": "12px",
          color: "#8B96A5",
          "white-space": "nowrap",
          overflow: "hidden",
          "text-overflow": "ellipsis",
        }}>
          {email.preview || ""}
        </div>
      </div>
    </div>
  );
};

// ============================================================================
// メール詳細パネル
// ============================================================================

export const EmailDetailPanel = (props: {
  emailId: string | null;
  onClose: () => void;
  onTrashed: () => void;
  onRead: (id: string) => void;
}) => {
  const [opened, setOpened] = createSignal<OpenedEmail | null>(null);
  const [openError, setOpenError] = createSignal<string | null>(null);
  const [loading, setLoading] = createSignal(false);
  const [trashing, setTrashing] = createSignal(false);
  const [trashError, setTrashError] = createSignal<string | null>(null);
  // key は `${filename}::${declared_mime}::${size_bytes}` (同名添付の区別)
  const [attachmentBlobs, setAttachmentBlobs] = createSignal<Record<string, { blobId: string; mime: string }>>({});
  const [downloading, setDownloading] = createSignal<string | null>(null);
  const [downloadMsg, setDownloadMsg] = createSignal<string | null>(null);
  const [verifying, setVerifying] = createSignal(false);
  const [verifiedMsg, setVerifiedMsg] = createSignal<string | null>(null);
  // 以前は mail_get_body と bec_get_score の 2 コマンドを呼んでいたが、
  // どちらもスタブで、メールを開くたびに必ず失敗していた。
  // mail_open は生 RFC 5322 をサーバから取得し、ローカル .eml と同じ
  // パイプラインで本文・BEC・添付・DLP をまとめて返す。
  const body = () => opened()?.body ?? null;
  const bec  = () => opened();

  createEffect(async () => {
    if (!props.emailId) return;
    setLoading(true);
    setOpenError(null);
    setTrashError(null);
    try {
      const data = await invoke<OpenedEmail>("mail_open", { emailId: props.emailId });
      setOpened(data);
      await invoke("mail_mark_read", { ids: [props.emailId] })
        .then(() => props.onRead(props.emailId as string))
        .catch(() => {});
      try {
        const refs = await invoke<{ filename: string; blob_id: string; mime: string; size: number }[]>(
          "mail_list_attachment_blobs", { emailId: props.emailId }
        );
        // 同名添付があると filename だけでは区別できない (D91) — (filename, mime, size)
        // の三つ組で突き合わせる。完全に同一の三つ組は byte-identical 相当なので
        // どちらを取っても同じ。
        const map: Record<string, { blobId: string; mime: string }> = {};
        for (const r of refs) map[`${r.filename}::${r.mime}::${r.size}`] = { blobId: r.blob_id, mime: r.mime };
        setAttachmentBlobs(map);
      } catch {
        // blobId が取れなくてもメール本体の表示は継続する。
        setAttachmentBlobs({});
      }
    } catch (e) {
      setOpened(null);
      setOpenError(String(e));
    } finally {
      setLoading(false);
    }
  });

  const handleTrash = async () => {
    if (!props.emailId || trashing()) return;
    if (!confirm(t("detail.confirmTrash"))) return;
    setTrashing(true);
    setTrashError(null);
    try {
      await invoke("mail_trash", { emailId: props.emailId });
      props.onTrashed();
      props.onClose();
    } catch (e) {
      setTrashError(String(e));
    } finally {
      setTrashing(false);
    }
  };

  const handleVerify = async () => {
    const email = opened();
    if (!email || verifying()) return;
    if (!confirm(t("detail.confirmVerified"))) return;
    setVerifying(true);
    setVerifiedMsg(null);
    try {
      await invoke("history_mark_verified", { email: extractEmailAddr(email.from) });
      setVerifiedMsg(t("detail.verifiedDone"));
    } catch (e) {
      setVerifiedMsg(t("detail.verifyFailedPrefix", { message: String(e) }));
    } finally {
      setVerifying(false);
    }
  };

  const handleDownload = async (filename: string, mime: string, size: number) => {
    const ref = attachmentBlobs()[`${filename}::${mime}::${size}`];
    if (!ref || !props.emailId) return;
    setDownloading(filename);
    setDownloadMsg(null);
    try {
      const result = await invoke<{
        filename: string; is_dangerous: boolean; risks: string[]; saved_path: string | null;
      }>("mail_download_attachment", { emailId: props.emailId, blobId: ref.blobId });
      setDownloadMsg(
        result.is_dangerous
          ? t("detail.downloadBlocked", { risks: result.risks.join(", ") })
          : t("detail.downloadSaved", { path: result.saved_path ?? "" })
      );
    } catch (e) {
      setDownloadMsg(t("detail.downloadFailed", { message: String(e) }));
    } finally {
      setDownloading(null);
    }
  };

  return (
    <div style={{
      flex: "1",
      display: "flex",
      "flex-direction": "column",
      background: "#0A0E14",
      overflow: "hidden",
    }}>
      {/* ツールバー: 閉じる / ゴミ箱へ移動 */}
      <div style={{
        display: "flex", "align-items": "center", "justify-content": "flex-end",
        gap: "8px", padding: "8px 16px", "border-bottom": "0.5px solid #1A2129",
      }}>
        <button
          onClick={handleTrash}
          disabled={trashing()}
          style={{
            background: "transparent", border: "1px solid #FF6B7040", color: "#FF6B70",
            "border-radius": "6px", padding: "5px 12px", "font-size": "12px",
            cursor: trashing() ? "not-allowed" : "pointer", opacity: trashing() ? 0.6 : 1,
          }}
        >
          {trashing() ? t("detail.deleting") : t("detail.trash")}
        </button>
        <button
          onClick={props.onClose}
          style={{
            background: "transparent", border: "1px solid #2A3441", color: "#8B96A5",
            "border-radius": "6px", padding: "5px 12px", "font-size": "12px", cursor: "pointer",
          }}
        >
          {t("detail.close")}
        </button>
      </div>

      <Show when={trashError()}>
        <div style={{
          padding: "6px 20px",
          "font-size": "11px",
          color: "#FF6B70",
          background: "#FF6B7012",
          "border-bottom": "0.5px solid #FF6B7040",
        }}>
          {t("detail.trashFailedPrefix", { message: trashError() ?? "" })}
        </div>
      </Show>

      {/* BEC 警告バナー */}
      <Show when={bec() && bec()!.bec_verdict !== "SAFE"}>
        <div style={{
          padding: "10px 20px",
          background: bec()!.bec_verdict === "DANGEROUS" ? "#FF6B7012" :
                      bec()!.bec_verdict === "SUSPICIOUS" ? "#E5A50012" : "#F5A62312",
          "border-bottom": `1px solid ${
            bec()!.bec_verdict === "DANGEROUS" ? "#FF6B7040" : "#F5A62340"
          }`,
          display: "flex",
          "align-items": "center",
          gap: "12px",
        }}>
          <div style={{
            "font-size": "12px",
            "font-weight": "600",
            color: bec()!.bec_verdict === "DANGEROUS" ? "#FF6B70" : "#F5A623",
          }}>
            ⚠ {bec()!.bec_verdict === "DANGEROUS"
              ? t("detail.becDanger")
              : t("detail.becCaution")}
          </div>
          <div style={{ flex: "1" }} />
          <Show when={bec()!.bec_signals.length > 0}>
            <span style={{ "font-size": "11px", color: "#8B96A5" }}>
              {t("detail.signals", { signals: bec()!.bec_signals.join(", ") })}
            </span>
          </Show>
          <button
            onClick={handleVerify}
            disabled={verifying()}
            style={{
              background: "transparent", border: "1px solid #8B96A540", color: "#8B96A5",
              "border-radius": "4px", padding: "3px 10px", "font-size": "11px",
              cursor: verifying() ? "not-allowed" : "pointer", "white-space": "nowrap",
            }}
          >
            {verifying() ? t("detail.processing") : t("detail.markVerified")}
          </button>
        </div>
      </Show>
      <Show when={verifiedMsg()}>
        <div style={{ padding: "6px 20px", "font-size": "11px", color: "#8B96A5" }}>
          {verifiedMsg()}
        </div>
      </Show>

      {/* 本文エリア */}
      <div style={{ flex: "1", overflow: "hidden", position: "relative" }}>
        <Show when={loading()}>
          <div style={{
            position: "absolute", inset: "0",
            display: "flex", "align-items": "center", "justify-content": "center",
            color: "#8B96A5", "font-size": "14px",
          }}>
            {t("inbox.loading")}
          </div>
        </Show>

        <Show when={!loading() && body()}>
          {/* レンダリング系の検出結果 (HTMLスマグリング / テキストQR / CSS外部参照)。
              kaname-render の検出器を実際に実行した結果をここに表示する。 */}
          <Show when={bec()!.attachments.some(a => a.is_dangerous) || bec()!.dlp_findings.length > 0}>
            <div style={{ padding: "8px 16px", "font-size": "12px", color: "#E5A500", background: "#E5A50012", "border-bottom": "0.5px solid #E5A50040" }}>
              <For each={bec()!.attachments.filter(a => a.is_dangerous)}>
                {a => <div>{t("detail.dangerousAttachment", { filename: a.filename, risks: a.risks.join(", ") })}</div>}
              </For>
              <For each={bec()!.dlp_findings}>
                {f => <div>{t("detail.sensitiveInfo", { finding: f })}</div>}
              </For>
            </div>
          </Show>
          <Show when={bec()!.oobv_level !== "none"}>
            <div style={{ padding: "8px 16px" }}>
              <OobvCeremony
                level={bec()!.oobv_level}
                message={bec()!.oobv_message}
                messageKey={bec()!.oobv_message_key}
                emailId={props.emailId ?? ""}
                sender={bec()!.from}
              />
            </div>
          </Show>
          <Show when={bec()!.deepfake_advisory.severity !== "None"}>
            {(() => {
              const adv = bec()!.deepfake_advisory;
              const strong = adv.severity === "High";
              return (
                <div style={{
                  padding: strong ? "8px 16px" : "6px 16px", "font-size": strong ? "12px" : "11px",
                  "font-weight": strong ? "600" : "400", color: strong ? "#FF6B70" : "#F5A623",
                  background: strong ? "#FF6B7012" : "#F5A62312",
                  "border-bottom": `0.5px solid ${strong ? "#FF6B7040" : "#F5A62340"}`,
                }}>
                  {t("detail.deepfakeBase", { filenames: adv.affected_attachments.map(a => a.filename).join(", ") })}
                  {adv.has_financial_context && t("detail.deepfakeFinancial")}
                  {adv.recommended_action === "OobvBeforePlay" &&
                    t("detail.deepfakeOobv")}
                  {adv.recommended_action === "PlayInSandbox" &&
                    t("detail.deepfakeSandbox")}
                </div>
              );
            })()}
          </Show>
          <Show when={bec()!.attachments.length > 0}>
            <div style={{ padding: "8px 16px", "font-size": "12px", "border-bottom": "0.5px solid #1A2129" }}>
              <For each={bec()!.attachments}>
                {a => (
                  <div style={{
                    display: "flex", "align-items": "center", gap: "8px", padding: "4px 0",
                  }}>
                    <span style={{ color: a.is_dangerous ? "#FF6B70" : "#8B96A5" }}>
                      📎 {a.filename}
                    </span>
                    <Show when={attachmentBlobs()[`${a.filename}::${a.declared_mime}::${a.size_bytes}`]}>
                      <button
                        onClick={() => handleDownload(a.filename, a.declared_mime, a.size_bytes)}
                        disabled={downloading() === a.filename}
                        style={{
                          background: "transparent", border: "1px solid #2A3441", color: "#00C4CC",
                          "border-radius": "4px", padding: "2px 8px", "font-size": "11px",
                          cursor: downloading() === a.filename ? "not-allowed" : "pointer",
                        }}
                      >
                        {downloading() === a.filename ? t("detail.downloading") : t("detail.download")}
                      </button>
                    </Show>
                  </div>
                )}
              </For>
              <Show when={downloadMsg()}>
                <div style={{ color: "#8B96A5", "font-size": "11px", "margin-top": "4px" }}>
                  {downloadMsg()}
                </div>
              </Show>
            </div>
          </Show>
          {/* MLS E2E: 処理イベント + 復号本文 (D1 Phase 4)。
              エンベロープを処理した結果をここに表示する。 */}
          <Show when={(bec()!.mls_events ?? []).length > 0}>
            <div style={{
              margin: "0",
              padding: "8px 16px",
              "font-size": "12px",
              color: "#00B368",
              background: "#00B36812",
              "border-bottom": "0.5px solid #00B36840",
            }}>
              <For each={bec()!.mls_events}>
                {(e) => <div>🔐 {e}</div>}
              </For>
            </div>
          </Show>
          <Show when={(bec()!.mls_plaintexts ?? []).length > 0}>
            <div style={{
              margin: "12px 16px",
              padding: "10px 12px",
              "border-radius": "8px",
              background: "#00B36812",
              border: "1px solid #00B36840",
            }}>
              <div style={{
                "font-weight": "600", "font-size": "12px", color: "#00B368",
                "margin-bottom": "4px",
              }}>
                {t("detail.decryptedBody")}
              </div>
              <For each={bec()!.mls_plaintexts}>
                {(plaintext) => (
                  <pre style={{
                    "font-size": "13px", color: "#D0D5DD",
                    "white-space": "pre-wrap", "font-family": "inherit",
                    margin: "0", "line-height": "1.6",
                  }}>{plaintext}</pre>
                )}
              </For>
            </div>
          </Show>

          <Show when={(body()!.render_risks ?? []).length > 0}>
            <div style={{
              margin: "0 0 12px 0",
              padding: "10px 12px",
              "border-radius": "8px",
              background: "#FFF4E5",
              border: "1px solid #F0B37E",
              color: "#7A4A00",
              "font-size": "13px",
              "line-height": "1.6",
            }}>
              <div style={{ "font-weight": "600", "margin-bottom": "4px" }}>
                {t("detail.renderRisksTitle")}
              </div>
              <For each={body()!.render_risks}>
                {(risk) => <div>・{risk}</div>}
              </For>
            </div>
          </Show>

          {/* サンドボックス化された iframe */}
          <iframe
            data-iframe-content
            srcdoc={body()!.srcdoc}
            sandbox={body()!.sandbox}
            // バックエンドの CSP を iframe csp 属性としても強制する
            // (srcdoc 内 <meta> CSP に加え、ブラウザ側でも独立に適用される
            // 二重防御 — ADR-010)。
            csp={body()!.csp}
            style={{
              width: "100%",
              height: "100%",
              border: "none",
              background: "transparent",
            }}
            title={t("detail.mailBodyTitle")}
          />
        </Show>

        <Show when={!loading() && !body() && props.emailId}>
          <div style={{
            display: "flex", "align-items": "center", "justify-content": "center",
            height: "100%", color: "#8B96A5",
          }}>
            {openError() ?? t("detail.openFailed")}
          </div>
        </Show>
      </div>
    </div>
  );
};

// ============================================================================
// メインInboxコンポーネント
// ============================================================================

export const Inbox = (props: { becAlerts?: number }) => {
  const [mailboxes, setMailboxes]       = createSignal<Mailbox[]>([]);
  const [selectedMbx, setSelectedMbx]  = createSignal<string | null>(null);
  const [emails, setEmails]             = createSignal<EmailListItem[]>([]);
  const [selectedEmail, setSelectedEmail] = createSignal<string | null>(null);
  const [loading, setLoading]           = createSignal(false);
  const [error, setError]               = createSignal<string | null>(null);
  // 検索: 保存済みメール (mail_search) を対象にする。
  // 従来この検索欄はハンドラ未バインドで機能していなかった (D10)。
  const [searchQuery, setSearchQuery]   = createSignal("");
  const [searching, setSearching]       = createSignal(false);
  /** サーバから取得できず、保存済みメールを表示していることを示す。 */
  const [offline, setOffline]           = createSignal(false);
  /** 一覧は PAGE 件ずつ取得する。直近のページが満杯なら続きがあるとみなす。 */
  const PAGE = 50;
  const [hasMore, setHasMore]           = createSignal(false);
  const [loadingMore, setLoadingMore]   = createSignal(false);
  /** 現在の取得範囲でローカル履歴へ保存できなかったメール数。 */
  const [saveFailureCount, setSaveFailureCount] = createSignal(0);

  /** ページネーション用: 新着ページを既存一覧に重複なく連結する。 */
  const appendEmails = (next: EmailListItem[]) => {
    setEmails(prev => {
      const seen = new Set(prev.map(e => e.id));
      return [...prev, ...next.filter(e => !seen.has(e.id))];
    });
  };

  /** サーバからメールを取得して一覧に反映する。 */
  const loadEmails = async (mbxId: string | null) => {
    if (!mbxId) return;
    setLoading(true);
    setError(null);
    setSaveFailureCount(0);
    try {
      // 未配線の mail_query_emails ではなく、実装済みの mail_fetch を使う。
      // mail_fetch は取得と同時に BEC 判定を行い、保存も行う。
      const items = await invoke<EmailListItem[]>("mail_fetch", {
        mailboxId: mbxId,
        limit:     PAGE,
        offset:    0,
      });
      setEmails(items);
      setSaveFailureCount(items.filter(item => item.save_failed === true).length);
      setHasMore(items.length === PAGE);
      setOffline(false);
    } catch (e) {
      // サーバに繋がらないときは、保存済みのメールを表示する。
      // 「取得できない」ことは「読めない」ことを意味しない。
      try {
        const stored = await invoke<StoredMessage[]>("mail_list_stored", {
          mailboxId: mbxId,
          limit:     PAGE,
          offset:    0,
        });
        setEmails(stored.map(storedToListItem));
        setHasMore(stored.length === PAGE);
        setOffline(true);
        setError(stored.length === 0 ? String(e) : null);
      } catch {
        setError(String(e));
        setOffline(false);
      }
    } finally {
      setLoading(false);
    }
  };

  /** 一覧・検索・オフラインのどの表示状態でも、次ページを末尾に追加する。 */
  const loadMore = async () => {
    const mbxId = selectedMbx();
    if (!mbxId || loading() || loadingMore()) return;
    setLoadingMore(true);
    setError(null);
    try {
      if (searching()) {
        const found = await invoke<StoredMessage[]>("mail_search", {
          query:  searchQuery().trim(),
          limit:  PAGE,
          offset: emails().length,
        });
        appendEmails(found.map(storedToListItem));
        setHasMore(found.length === PAGE);
      } else if (offline()) {
        const stored = await invoke<StoredMessage[]>("mail_list_stored", {
          mailboxId: mbxId,
          limit:     PAGE,
          offset:    emails().length,
        });
        appendEmails(stored.map(storedToListItem));
        setHasMore(stored.length === PAGE);
      } else {
        const items = await invoke<EmailListItem[]>("mail_fetch", {
          mailboxId: mbxId,
          limit:     PAGE,
          offset:    emails().length,
        });
        appendEmails(items);
        const failed = items.filter(item => item.save_failed === true).length;
        if (failed > 0) setSaveFailureCount(count => count + failed);
        setHasMore(items.length === PAGE);
      }
    } catch (e) {
      setError(String(e));
    } finally {
      setLoadingMore(false);
    }
  };

  /** 保存済みメールを検索し、一覧を結果で置き換える。 */
  const runSearch = async () => {
    const q = searchQuery().trim();
    if (!q) {
      // 空文字で Enter → 検索を解除して通常の一覧に戻す。
      setSearching(false);
      setError(null);
      void loadEmails(selectedMbx());
      return;
    }
    setSearching(true);
    setError(null);
    try {
      // StoredMessage は EmailListItem と形が異なるため詰め替える。
      // 保存済みメールには starred/mls の情報が無いので false を入れる
      // (不明な値を true と偽らない)。
      const found = await invoke<StoredMessage[]>("mail_search", { query: q, limit: PAGE, offset: 0 });
      setEmails(found.map(storedToListItem));
      setHasMore(found.length === PAGE);
    } catch (e) {
      setError(String(e));
      setEmails([]);
    }
  };

  // 起動時にメールボックスを読み込む
  createEffect(async () => {
    try {
      const mbxs = await invoke<Mailbox[]>("mail_get_mailboxes");
      setMailboxes(mbxs);
      // 受信トレイをデフォルト選択
      const inbox = mbxs.find(m => m.role === "inbox") || mbxs[0];
      if (inbox) setSelectedMbx(inbox.id);
    } catch (e) {
      setError(String(e));
    }
  });

  // メールボックス変更時にメールを読み込む (検索中は上書きしない)
  createEffect(async () => {
    const mbxId = selectedMbx();
    if (!mbxId || searching()) return;
    await loadEmails(mbxId);
  });

  const selectedMbxInfo = () => mailboxes().find(m => m.id === selectedMbx());

  return (
    <div style={{
      display: "flex",
      height: "100vh",
      background: "#0A0E14",
      color: "#F5F7FA",
      "font-family": "-apple-system, 'Hiragino Sans', 'Noto Sans JP', sans-serif",
      overflow: "hidden",
    }}>
      {/* ── サイドバー ── */}
      <aside style={{
        width: "220px",
        "flex-shrink": "0",
        background: "#0D1219",
        "border-right": "1px solid #1F2833",
        display: "flex",
        "flex-direction": "column",
        overflow: "hidden",
      }}>
        {/* ロゴ */}
        <div style={{
          padding: "18px 16px 12px",
          "border-bottom": "1px solid #1F2833",
          display: "flex",
          "align-items": "center",
          gap: "10px",
        }}>
          <div style={{
            width: "28px", height: "28px",
            "border-radius": "6px",
            background: "linear-gradient(135deg, #00C4CC, #00A5AC)",
            display: "flex", "align-items": "center", "justify-content": "center",
            "font-size": "16px",
            "font-style": "italic",
            "font-weight": "700",
            color: "#00C4CC",
            position: "relative",
          }}>
            <div style={{
              position: "absolute", inset: "2px",
              background: "#0D1219",
              "border-radius": "4px",
              display: "flex", "align-items": "center", "justify-content": "center",
            }}>要</div>
          </div>
          <span style={{ "font-size": "15px", "font-weight": "600" }}>Kaname</span>
        </div>

        {/* メールボックスリスト */}
        <nav style={{ flex: "1", "overflow-y": "auto", padding: "8px 0" }}>
          <For each={mailboxes()}>
            {(mbx) => (
              <button
                onClick={() => { setSelectedMbx(mbx.id); setSelectedEmail(null); }}
                style={{
                  width: "100%",
                  padding: "8px 16px",
                  display: "flex",
                  "align-items": "center",
                  gap: "10px",
                  background: selectedMbx() === mbx.id ? "#1A2129" : "transparent",
                  border: "none",
                  cursor: "pointer",
                  color: selectedMbx() === mbx.id ? "#F5F7FA" : "#8B96A5",
                  "font-size": "13px",
                  "border-radius": "6px",
                  margin: "0 6px",
                  transition: "background 0.1s, color 0.1s",
                  "text-align": "left",
                }}
              >
                <span style={{ flex: "1" }}>{mbx.name}</span>
                <Show when={mbx.unread_emails > 0}>
                  <span style={{
                    background: selectedMbx() === mbx.id ? "#00C4CC" : "#00C4CC30",
                    color: selectedMbx() === mbx.id ? "#0A0E14" : "#00C4CC",
                    "border-radius": "10px",
                    "font-size": "10px",
                    "font-weight": "700",
                    padding: "1px 6px",
                    "min-width": "18px",
                    "text-align": "center",
                  }}>
                    {mbx.unread_emails}
                  </span>
                </Show>
              </button>
            )}
          </For>
        </nav>

        {/* セキュリティポスチャー — 実状態を表示する。
            BEC 警戒がある・オフラインのときに緑を偽らない。 */}
        {(() => {
          const bec = props.becAlerts ?? 0;
          const [text, color] =
            offline()        ? [t("inbox.statusOffline"), "#8B96A5"] :
            bec > 0          ? [t("inbox.statusBecAlerts", { count: bec }), "#FF6B70"] :
                               [t("inbox.statusOk"), "#00B368"];
          return (
            <div style={{
              padding: "12px 16px",
              "border-top": "1px solid #1F2833",
              display: "flex",
              "align-items": "center",
              gap: "6px",
              "font-size": "11px",
              color,
            }}>
              <div style={{
                width: "6px", height: "6px",
                "border-radius": "50%",
                background: color,
                animation: "pulse 2s infinite",
              }} />
              {text}
            </div>
          );
        })()}
      </aside>

      {/* ── メールリスト ── */}
      <div style={{
        width: "340px",
        "flex-shrink": "0",
        "border-right": "1px solid #1F2833",
        display: "flex",
        "flex-direction": "column",
        overflow: "hidden",
      }}>
        {/* ヘッダー */}
        <div style={{
          padding: "14px 16px 12px",
          "border-bottom": "1px solid #1F2833",
        }}>
          <h1 style={{
            "font-size": "15px",
            "font-weight": "600",
            "margin-bottom": "8px",
          }}>
            {selectedMbxInfo()?.name || t("inbox.defaultMailbox")}
          </h1>
          {/* 検索バー — 保存済みメールを対象に検索する。
              従来はハンドラが未バインドで「飾り」だった (D10)。 */}
          <input
            type="text"
            placeholder={t("inbox.searchPlaceholder")}
            value={searchQuery()}
            onInput={(e) => setSearchQuery(e.currentTarget.value)}
            onKeyDown={(e) => { if (e.key === "Enter") void runSearch(); }}
            style={{
              width: "100%",
              background: "#12181F",
              border: "1px solid #2A3441",
              "border-radius": "6px",
              padding: "7px 12px",
              color: "#F5F7FA",
              "font-size": "13px",
              outline: "none",
              "box-sizing": "border-box",
            }}
          />
        </div>

        {/* オフライン表示中のバナー: 何を見ているかを偽らない */}
        <Show when={offline()}>
          <div style={{
            padding: "6px 16px", "font-size": "11px", color: "#F5A623",
            background: "#F5A62312", "border-bottom": "0.5px solid #F5A62340",
          }}>
            {t("inbox.offlineBanner")}
          </div>
        </Show>

        {/* 保存失敗の通知: 取得はできても履歴・オフライン検索へ残らないことを隠さない */}
        <Show when={saveFailureCount() > 0}>
          <div style={{
            padding: "6px 16px", "font-size": "11px", color: "#F5A623",
            background: "#F5A62312", "border-bottom": "0.5px solid #F5A62340",
          }}>
            {t("inbox.saveFailureBanner", { count: saveFailureCount() })}
          </div>
        </Show>

        {/* メールリスト本体 */}
        <div style={{ flex: "1", "overflow-y": "auto" }}>
          <Switch>
            <Match when={loading()}>
              <div style={{
                display: "flex", "align-items": "center", "justify-content": "center",
                height: "200px", color: "#8B96A5", "font-size": "13px",
              }}>
                {t("inbox.loading")}
              </div>
            </Match>
            <Match when={error()}>
              <div style={{
                padding: "20px", color: "#FF6B70", "font-size": "13px",
                "text-align": "center",
              }}>
                {t("inbox.errorPrefix", { message: error() ?? "" })}
              </div>
            </Match>
            <Match when={emails().length === 0 && !loading()}>
              <div style={{
                display: "flex", "flex-direction": "column",
                "align-items": "center", "justify-content": "center",
                height: "200px", gap: "8px",
              }}>
                <div style={{ "font-size": "32px", opacity: "0.3" }}>📭</div>
                <div style={{ color: "#8B96A5", "font-size": "13px" }}>{t("inbox.empty")}</div>
              </div>
            </Match>
            <Match when={true}>
              <For each={emails()}>
                {(email) => (
                  <EmailItem
                    email={email}
                    selected={selectedEmail() === email.id}
                    onSelect={() => setSelectedEmail(email.id)}
                  />
                )}
              </For>
              <Show when={hasMore()}>
                <button
                  type="button"
                  disabled={loadingMore()}
                  onClick={() => void loadMore()}
                  style={{
                    display: "block",
                    width: "100%",
                    padding: "10px",
                    "border": "none",
                    "border-top": "1px solid #E3E8EE",
                    background: "transparent",
                    color: "#4A6FA5",
                    "font-size": "13px",
                    cursor: loadingMore() ? "default" : "pointer",
                  }}
                >
                  {loadingMore() ? t("inbox.loadingMore") : t("inbox.loadMore")}
                </button>
              </Show>
            </Match>
          </Switch>
        </div>
      </div>

      {/* ── メール詳細 ── */}
      <Show
        when={selectedEmail()}
        fallback={
          <div style={{
            flex: "1",
            display: "flex",
            "flex-direction": "column",
            "align-items": "center",
            "justify-content": "center",
            color: "#8B96A5",
            gap: "12px",
          }}>
            <div style={{ "font-size": "48px", opacity: "0.2" }}>✉</div>
            <div style={{ "font-size": "14px" }}>{t("inbox.selectMessage")}</div>
          </div>
        }
      >
        <EmailDetailPanel
          emailId={selectedEmail()}
          onClose={() => setSelectedEmail(null)}
          onTrashed={() => void loadEmails(selectedMbx())}
          onRead={(id) => {
            setEmails(list => list.map(e => (e.id === id ? { ...e, is_read: true } : e)));
            setMailboxes(list =>
              list.map(m => (m.id === selectedMbx() && m.unread_emails > 0
                ? { ...m, unread_emails: m.unread_emails - 1 }
                : m))
            );
          }}
        />
      </Show>

      <style>{`
        @keyframes pulse {
          0%, 100% { opacity: 1; }
          50% { opacity: 0.4; }
        }
        * { -webkit-font-smoothing: antialiased; box-sizing: border-box; }
        ::-webkit-scrollbar { width: 4px; }
        ::-webkit-scrollbar-track { background: transparent; }
        ::-webkit-scrollbar-thumb { background: #2A3441; border-radius: 2px; }
        button:hover { opacity: 0.9; }
        input::placeholder { color: #8B96A5; }
        input:focus { border-color: #00C4CC40 !important; }
      `}</style>
    </div>
  );
};

export default Inbox;
