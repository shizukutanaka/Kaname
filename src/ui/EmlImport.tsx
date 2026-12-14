// src/ui/EmlImport.tsx
//
// ローカルの .eml ファイルを読み込み、**実際のメール**を Kaname の
// パイプライン全体 (MIME 解析 → 認証評価 → BEC 判定 → サニタイズ →
// レンダリング系検出) に通して結果を表示する画面。
//
// これまで本製品には実メールの入口が存在せず、すべての検出器は
// モックデータしか見ていなかった (docs/gap-analysis.md D10)。
// JMAP 受信の配線を待たずに実データで動かせる唯一の経路である。
//
// ネイティブのファイル選択ダイアログ (tauri-plugin-dialog) は未導入のため、
// パスを直接入力する方式にしている。

import { createSignal, For, Show } from "solid-js";
import { invoke } from "@tauri-apps/api/core";
import { OobvCeremony } from "./OobvCeremony";
import { t } from "../i18n";

interface BodyDto {
  srcdoc: string;
  sandbox: string;
  csp: string;
  is_mls: boolean;
  render_risks: string[];
}

interface ImportedEmail {
  from: string;
  subject: string;
  auth: string;
  bec_verdict: string;
  bec_score: number;
  bec_signals: string[];
  attachments: AttachmentScan[];
  body: BodyDto;
  /** 本文中に検出された機微情報 (DLP)。転送・返信時の漏洩リスク。 */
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

/** 判定に応じた配色。危険なものほど強い色にする。 */
function verdictStyle(v: string): { bg: string; fg: string; border: string } {
  switch (v) {
    case "DANGEROUS":
      return { bg: "#FDECEA", fg: "#8B1A10", border: "#E5A29B" };
    case "SUSPICIOUS":
      return { bg: "#FFF4E5", fg: "#7A4A00", border: "#F0B37E" };
    case "ADVISORY":
      return { bg: "#FFF9E5", fg: "#6B5600", border: "#E8D07A" };
    case "SAFE":
      return { bg: "#EAF6EC", fg: "#1E5B2A", border: "#9CC9A6" };
    default:
      // UNKNOWN 等。判定できなかったことを安全と見せない中間色。
      return { bg: "#EEF1F4", fg: "#3D4650", border: "#C3CBD4" };
  }
}

interface FolderScanEntry {
  file: string;
  from: string;
  subject: string;
  verdict: string;
  score: number;
  /** 本文中に検出された機微情報 (DLP) の件数。 */
  dlp_count: number;
  /** 危険と判定された添付ファイルの件数。 */
  attachment_risk_count: number;
}

interface AttachmentScan {
  filename: string;
  declared_mime: string;
  size_bytes: number;
  risks: string[];
  is_dangerous: boolean;
}

interface CampaignSummary {
  shared_infrastructure: string;
  email_count: number;
  threat_score: number;
}

interface FolderScanResult {
  analyzed: number;
  failed: [string, string][];
  verdict_counts: [string, number][];
  emails: FolderScanEntry[];
  campaigns: CampaignSummary[];
}

interface Conversation {
  kind: "conversation";
  transcript: {
    title?: string;
    participants: { name: string; email?: string }[];
    messages: { from: number; at: string; text: string }[];
  };
  linked_emails: (string | null)[];
}

type TranscriptImport = Conversation | { kind: "email"; email: ImportedEmail };

export function EmlImport() {
  const [path, setPath] = createSignal("");
  const [result, setResult] = createSignal<ImportedEmail | null>(null);
  const [folder, setFolder] = createSignal<FolderScanResult | null>(null);
  const [error, setError] = createSignal<string | null>(null);
  const [loading, setLoading] = createSignal(false);
  const [threadPaths, setThreadPaths] = createSignal("");
  const [conversation, setConversation] = createSignal<Conversation | null>(null);
  const paths = () => threadPaths().split("\n").map(p => p.trim()).filter(Boolean);

  const transfer = async (mode: "open" | "export") => {
    setLoading(true);
    setError(null);
    setResult(null);
    setFolder(null);
    setConversation(null);
    try {
      if (mode === "open") {
        const r = await invoke<TranscriptImport>("transcript_import_eml", { path: paths()[0] });
        if (r.kind === "email") setResult(r.email);
        else setConversation(r);
      } else {
        const eml = await invoke<string>("transcript_export_thread", { paths: paths() });
        const url = URL.createObjectURL(new Blob([eml], { type: "message/rfc822" }));
        const link = document.createElement("a");
        link.href = url;
        link.download = "transcript.eml";
        link.click();
        URL.revokeObjectURL(url);
      }
    } catch (e) {
      setError(String(e));
    } finally {
      setLoading(false);
    }
  };

  // フォルダ一括解析。kaname-radar (PCR) は複数メールを見比べて初めて
  // 機能するため、この経路でのみキャンペーン検出が有効になる。
  const scanFolder = async () => {
    const p = path().trim();
    if (!p) {
      setError(t("eml.folderPathRequired"));
      return;
    }
    setLoading(true);
    setError(null);
    setResult(null);
    setFolder(null);
    setConversation(null);
    try {
      const r = await invoke<FolderScanResult>("mail_scan_folder", { path: p });
      setFolder(r);
    } catch (e) {
      setError(String(e));
    } finally {
      setLoading(false);
    }
  };

  const analyze = async () => {
    const p = path().trim();
    if (!p) {
      setError(t("eml.filePathRequired"));
      return;
    }
    setLoading(true);
    setError(null);
    setResult(null);
    setFolder(null);
    setConversation(null);
    try {
      const r = await invoke<ImportedEmail>("mail_import_eml", { path: p });
      setResult(r);
    } catch (e) {
      setError(String(e));
    } finally {
      setLoading(false);
    }
  };

  return (
    <div style={{ padding: "24px", "max-width": "900px", margin: "0 auto" }}>
      <h2 style={{ "font-size": "20px", "font-weight": "600", "margin-bottom": "6px" }}>
        {t("eml.title")}
      </h2>
      <p style={{ color: "#8B96A5", "font-size": "13px", "margin-bottom": "16px", "line-height": "1.7" }}>
        {t("eml.introPre")} <code>.eml</code> {t("eml.introPost")}
      </p>

      <div style={{ display: "flex", gap: "8px", "margin-bottom": "16px" }}>
        <input
          type="text"
          value={path()}
          onInput={(e) => setPath(e.currentTarget.value)}
          onKeyDown={(e) => { if (e.key === "Enter") void analyze(); }}
          placeholder="/path/to/message.eml"
          style={{
            flex: "1",
            padding: "10px 12px",
            "border-radius": "8px",
            border: "1px solid #C3CBD4",
            "font-size": "14px",
          }}
        />
        <button
          onClick={() => void analyze()}
          disabled={loading()}
          style={{
            padding: "10px 18px",
            "border-radius": "8px",
            border: "none",
            background: loading() ? "#9AA5B1" : "#1F6FEB",
            color: "#fff",
            "font-size": "14px",
            "font-weight": "600",
            cursor: loading() ? "default" : "pointer",
          }}
        >
          {loading() ? t("eml.analyzing") : t("eml.analyzeOne")}
        </button>
        <button
          onClick={() => void scanFolder()}
          disabled={loading()}
          title={t("eml.scanFolderTitle")}
          style={{
            padding: "10px 18px",
            "border-radius": "8px",
            border: "1px solid #1F6FEB",
            background: "#fff",
            color: "#1F6FEB",
            "font-size": "14px",
            "font-weight": "600",
            cursor: loading() ? "default" : "pointer",
          }}
        >
          {t("eml.scanFolder")}
        </button>
      </div>

      <details style={{ "margin-bottom": "16px", "font-size": "14px" }}>
        <summary style={{ cursor: "pointer", "font-weight": "600" }}>{t("eml.transcript")}</summary>
        <label style={{ display: "block", margin: "12px 0", "line-height": "1.6" }}>
          {t("eml.transcriptPaths")}
          <textarea
            rows={3}
            value={threadPaths()}
            onInput={e => setThreadPaths(e.currentTarget.value)}
            disabled={loading()}
            placeholder="/path/to/message.eml"
            style={{ display: "block", width: "100%", "box-sizing": "border-box", padding: "8px", "border-radius": "8px", border: "1px solid #C3CBD4" }}
          />
        </label>
        <div style={{ display: "flex", gap: "8px", "flex-wrap": "wrap" }}>
          <button disabled={loading() || paths().length !== 1} onClick={() => void transfer("open")}>
            {t("eml.openTranscript")}
          </button>
          <button disabled={loading() || !paths().length} onClick={() => void transfer("export")}>
            {t("eml.exportThread")}
          </button>
        </div>
      </details>

      <Show when={conversation()}>
        {(view) => (
          <section style={{ "overflow-wrap": "anywhere" }}>
            <h3>{view().transcript.title || t("eml.transcript")}</h3>
            <p>{t("eml.transcriptTrust")}</p>
            <ol>
              <For each={view().transcript.participants}>
                {(p, index) => (
                  <li>
                    <bdi>{p.name}</bdi> <bdi>{p.email}</bdi>
                    <Show when={view().linked_emails[index()]}>
                      {email => <span> · {t("eml.cardMatch")} <bdi>{email()}</bdi></span>}
                    </Show>
                  </li>
                )}
              </For>
            </ol>
            <For each={view().transcript.messages} fallback={<p>{t("eml.emptyTranscript")}</p>}>
              {m => (
                <article style={{ "border-top": "1px solid #C3CBD4", padding: "12px 0" }}>
                  <strong>#{m.from + 1} <bdi>{view().transcript.participants[m.from].name.slice(0, 100)}</bdi></strong>
                  {" · "}<time>{m.at}</time>
                  <div style={{ "white-space": "pre-wrap", "margin-top": "6px" }}>{m.text}</div>
                </article>
              )}
            </For>
          </section>
        )}
      </Show>

      <Show when={error()}>
        <div style={{
          padding: "10px 12px", "border-radius": "8px",
          background: "#FDECEA", border: "1px solid #E5A29B",
          color: "#8B1A10", "font-size": "13px", "margin-bottom": "16px",
        }}>
          {error()}
        </div>
      </Show>

      <Show when={folder()}>
        {(f) => (
          <div style={{ "margin-bottom": "20px" }}>
            <div style={{ "font-size": "15px", "font-weight": "600", "margin-bottom": "8px" }}>
              {t("eml.analyzedCount", { count: f().analyzed })}
            </div>

            {/* 判定の内訳 */}
            <div style={{ display: "flex", gap: "8px", "flex-wrap": "wrap", "margin-bottom": "12px" }}>
              <For each={f().verdict_counts}>
                {([v, n]) => {
                  const st = verdictStyle(v);
                  return (
                    <span style={{
                      padding: "4px 10px", "border-radius": "999px",
                      background: st.bg, border: `1px solid ${st.border}`,
                      color: st.fg, "font-size": "12px", "font-weight": "600",
                    }}>{v}: {n}</span>
                  );
                }}
              </For>
            </div>

            {/* キャンペーン検出 (複数メール横断) */}
            <Show when={f().campaigns.length > 0}>
              <div style={{
                padding: "10px 12px", "border-radius": "8px",
                background: "#FDECEA", border: "1px solid #E5A29B",
                color: "#8B1A10", "font-size": "13px",
                "line-height": "1.6", "margin-bottom": "12px",
              }}>
                <div style={{ "font-weight": "600", "margin-bottom": "4px" }}>
                  {t("eml.campaignDetected")}
                </div>
                <For each={f().campaigns}>
                  {(c) => (
                    <div>
                      {t("eml.campaignPattern", { pattern: c.shared_infrastructure, count: c.email_count, score: c.threat_score.toFixed(2) })}
                    </div>
                  )}
                </For>
              </div>
            </Show>

            {/* 危険度順の一覧 */}
            <div style={{ border: "1px solid #C3CBD4", "border-radius": "8px", overflow: "hidden" }}>
              <For each={f().emails}>
                {(e) => {
                  const st = verdictStyle(e.verdict);
                  return (
                    <div style={{
                      display: "flex", gap: "10px", "align-items": "center",
                      padding: "8px 12px", "border-bottom": "1px solid #E6EAEE",
                      "font-size": "13px",
                    }}>
                      <span style={{
                        padding: "2px 8px", "border-radius": "999px",
                        background: st.bg, color: st.fg, border: `1px solid ${st.border}`,
                        "font-size": "11px", "font-weight": "700", "white-space": "nowrap",
                      }}>{e.verdict}</span>
                      <span style={{ flex: "1", overflow: "hidden", "text-overflow": "ellipsis", "white-space": "nowrap" }}>
                        {e.subject || t("inbox.noSubject")}
                      </span>
                      <Show when={e.attachment_risk_count > 0}>
                        <span style={{
                          padding: "2px 8px", "border-radius": "999px",
                          background: "#FDECEA", color: "#8B1A10",
                          border: "1px solid #E5A29B",
                          "font-size": "11px", "font-weight": "700", "white-space": "nowrap",
                        }}>{t("eml.attachmentCount", { count: e.attachment_risk_count })}</span>
                      </Show>
                      <Show when={e.dlp_count > 0}>
                        <span style={{
                          padding: "2px 8px", "border-radius": "999px",
                          background: "#EAF1FB", color: "#123B75",
                          border: "1px solid #9DBDEA",
                          "font-size": "11px", "font-weight": "700", "white-space": "nowrap",
                        }}>{t("eml.dlpCount", { count: e.dlp_count })}</span>
                      </Show>
                      <span style={{ color: "#8B96A5", "white-space": "nowrap" }}>{e.from}</span>
                    </div>
                  );
                }}
              </For>
            </div>

            {/* 失敗したファイルも隠さず表示する */}
            <Show when={f().failed.length > 0}>
              <div style={{ "margin-top": "10px", "font-size": "12px", color: "#8B1A10" }}>
                <div style={{ "font-weight": "600" }}>{t("eml.failedFiles")}</div>
                <For each={f().failed}>{([file, why]) => <div>・{file}: {why}</div>}</For>
              </div>
            </Show>
          </div>
        )}
      </Show>

      <Show when={result()}>
        {(r) => {
          const s = verdictStyle(r().bec_verdict);
          return (
            <div>
              {/* 判定サマリ */}
              <div style={{
                padding: "14px 16px", "border-radius": "10px",
                background: s.bg, border: `1px solid ${s.border}`, color: s.fg,
                "margin-bottom": "16px",
              }}>
                <div style={{ "font-size": "16px", "font-weight": "700", "margin-bottom": "4px" }}>
                  {t("eml.becVerdict", { verdict: r().bec_verdict, score: r().bec_score.toFixed(2) })}
                </div>
                <Show when={r().bec_signals.length > 0} fallback={
                  <div style={{ "font-size": "13px" }}>{t("eml.noDangerSigns")}</div>
                }>
                  <div style={{ "font-size": "13px", "line-height": "1.7" }}>
                    <For each={r().bec_signals}>{(sig) => <div>・{sig}</div>}</For>
                  </div>
                </Show>
              </div>

              {/* メタ情報 */}
              <dl style={{
                display: "grid", "grid-template-columns": "120px 1fr",
                gap: "6px 12px", "font-size": "13px", "margin-bottom": "16px",
              }}>
                <dt style={{ color: "#8B96A5" }}>{t("eml.sender")}</dt>
                <dd style={{ margin: "0" }}>{r().from || t("eml.unknown")}</dd>
                <dt style={{ color: "#8B96A5" }}>{t("eml.subject")}</dt>
                <dd style={{ margin: "0" }}>{r().subject || t("inbox.noSubject")}</dd>
                <dt style={{ color: "#8B96A5" }}>{t("eml.auth")}</dt>
                <dd style={{ margin: "0" }}>{r().auth}</dd>
                <Show when={r().attachments.length > 0}>
                  <dt style={{ color: "#8B96A5" }}>{t("eml.attachments")}</dt>
                  <dd style={{ margin: "0" }}>
                    <For each={r().attachments}>
                      {(a) => (
                        <div style={{ "margin-bottom": "4px" }}>
                          <span style={{
                            padding: "1px 7px", "border-radius": "999px",
                            background: a.is_dangerous ? "#FDECEA" : "#EAF6EC",
                            color: a.is_dangerous ? "#8B1A10" : "#1E5B2A",
                            border: `1px solid ${a.is_dangerous ? "#E5A29B" : "#9CC9A6"}`,
                            "font-size": "11px", "font-weight": "700", "margin-right": "6px",
                          }}>{a.is_dangerous ? t("eml.attachmentDanger") : t("eml.attachmentSafe")}</span>
                          {a.filename}
                          <span style={{ color: "#8B96A5" }}> ({a.declared_mime})</span>
                          <For each={a.risks}>
                            {(risk) => (
                              <div style={{ color: "#7A4A00", "margin-left": "12px" }}>・{risk}</div>
                            )}
                          </For>
                        </div>
                      )}
                    </For>
                  </dd>
                </Show>
              </dl>

              {/* 帯域外検証 (OOBV) の推奨 + 電話確認セレモニー */}
              <Show when={r().oobv_level !== "none"}>
                <OobvCeremony
                  level={r().oobv_level}
                  message={r().oobv_message}
                  messageKey={r().oobv_message_key}
                  emailId={path()}
                  sender={r().from}
                />
              </Show>

              {/* Deepfake (音声/動画添付) の警告 */}
              <Show when={r().deepfake_advisory.severity !== "None"}>
                {(() => {
                  const adv = r().deepfake_advisory;
                  const strong = adv.severity === "High";
                  return (
                    <div style={{
                      padding: "10px 12px", "border-radius": "8px",
                      background: strong ? "#FDECEC" : "#FBF6E9",
                      border: `1px solid ${strong ? "#FF6B7060" : "#E5A50060"}`,
                      color: strong ? "#8A1F22" : "#6B4E00", "font-size": "13px",
                      "line-height": "1.6", "margin-bottom": "12px",
                      "font-weight": strong ? 600 : 400,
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

              {/* 機微情報の検出 (DLP) */}
              <Show when={(r().dlp_findings ?? []).length > 0}>
                <div style={{
                  padding: "10px 12px", "border-radius": "8px",
                  background: "#EAF1FB", border: "1px solid #9DBDEA",
                  color: "#123B75", "font-size": "13px",
                  "line-height": "1.6", "margin-bottom": "12px",
                }}>
                  <div style={{ "font-weight": "600", "margin-bottom": "4px" }}>
                    {t("eml.dlpDetected")}
                  </div>
                  <For each={r().dlp_findings}>{(d) => <div>・{d}</div>}</For>
                </div>
              </Show>

              {/* 本文のリスク検出 */}
              <Show when={(r().body.render_risks ?? []).length > 0}>
                <div style={{
                  padding: "10px 12px", "border-radius": "8px",
                  background: "#FFF4E5", border: "1px solid #F0B37E",
                  color: "#7A4A00", "font-size": "13px",
                  "line-height": "1.6", "margin-bottom": "12px",
                }}>
                  <div style={{ "font-weight": "600", "margin-bottom": "4px" }}>
                    {t("detail.renderRisksTitle")}
                  </div>
                  <For each={r().body.render_risks}>{(risk) => <div>・{risk}</div>}</For>
                </div>
              </Show>

              {/* MLS E2E: 処理イベント + 復号された本文 (D1 Phase 4) */}
              <Show when={(r().mls_events ?? []).length > 0}>
                <div style={{
                  padding: "10px 12px", "border-radius": "8px",
                  background: "#EAF6EC", border: "1px solid #9CC9A6",
                  color: "#1E5B2A", "font-size": "13px",
                  "line-height": "1.6", "margin-bottom": "12px",
                }}>
                  <div style={{ "font-weight": "600", "margin-bottom": "4px" }}>
                    {t("eml.mlsProcessed")}
                  </div>
                  <For each={r().mls_events}>{(e) => <div>・{e}</div>}</For>
                </div>
              </Show>
              <Show when={(r().mls_plaintexts ?? []).length > 0}>
                <div style={{
                  padding: "10px 12px", "border-radius": "8px",
                  background: "#EAF6EC", border: "1px solid #9CC9A6",
                  "margin-bottom": "12px",
                }}>
                  <div style={{
                    "font-weight": "600", "font-size": "13px", color: "#1E5B2A",
                    "margin-bottom": "4px",
                  }}>
                    {t("detail.decryptedBody")}
                  </div>
                  <For each={r().mls_plaintexts}>
                    {(t) => (
                      <pre style={{
                        "font-size": "13px", color: "#1E5B2A",
                        "white-space": "pre-wrap", "font-family": "inherit",
                        margin: "0", "line-height": "1.6",
                      }}>{t}</pre>
                    )}
                  </For>
                </div>
              </Show>

              {/* サニタイズ済み本文 */}
              <div style={{ "font-size": "13px", color: "#8B96A5", "margin-bottom": "6px" }}>
                {t("eml.sanitizedBody")}
              </div>
              <iframe
                srcdoc={r().body.srcdoc}
                sandbox={r().body.sandbox}
                // srcdoc 内 <meta> CSP に加え iframe csp 属性でも強制 (二重防御)。
                csp={r().body.csp}
                style={{
                  width: "100%", height: "360px",
                  border: "1px solid #C3CBD4", "border-radius": "8px",
                  background: "#fff",
                }}
                title={t("eml.sanitizedTitle")}
              />
            </div>
          );
        }}
      </Show>
    </div>
  );
}
