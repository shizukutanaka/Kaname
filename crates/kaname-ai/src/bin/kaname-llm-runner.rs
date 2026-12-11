//! kaname-llm-runner — Dual-LLM 用の推論ワーカープロセス (D2 Phase 3)。
//!
//! `subprocess.rs` が `sandbox-exec` (macOS) / seccomp (Linux) 経由で
//! 起動する分離プロセス本体。stdin に `LlmRequest` の JSON-Lines を
//! 受け取り、stdout に `LlmResponse` の JSON-Lines を返す。
//!
//! 起動引数: `--mode quarantined|privileged --model <path> [--seccomp <path>]`
//! (`--seccomp` は Linux 側で seccomp-bpf を適用するためのプロファイル
//! パス — 本バイナリ自身は適用処理を持たず、親がサンドボックスを施す。
//! 引数として受け取るのは将来の自己適用実装との互換のため)。
//!
//! モデルロードに失敗した場合は stderr に理由を出して即終了する —
//! 呼び出し側は stdout EOF (空行) をプロセス死亡として検出する。

#![deny(unsafe_code)]

use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use kaname_ai::llm_bridge::{InferenceRequest, LocalLlmRunner, ModelConfig, Role, Turn};
use kaname_ai::subprocess::{LlmRequest, LlmResponse, MAX_RESPONSE_LINE_BYTES};

/// stdin のリクエスト1行の最大バイト数。親側の応答上限
/// (`subprocess.rs` の `MAX_RESPONSE_LINE_BYTES` = 4MB) と同値で対称化する —
/// 子側だけ無制限だと、改行を送らない巨大な1行で runner プロセスの
/// メモリが無制限に増える (LLM IPC バッファ OOM 防止)。
const MAX_REQUEST_LINE_BYTES: usize = MAX_RESPONSE_LINE_BYTES;

/// stdin からの1行読み取り結果。
enum RequestRead {
    /// 上限以内の1行 (末尾改行を含む、EOF 部分行もここ)。
    Line(String),
    /// 上限超過。行の残りは改行まで破棄済みで、次の行から継続可能。
    TooLong,
    /// EOF または I/O エラー。ループを終了する。
    Eof,
}

/// stdin からリクエスト1行を上限付きで読み取る。
/// `BufRead::read_line` と同じ契約 (末尾改行を含む) だが、
/// MAX_REQUEST_LINE_BYTES を超える行は `TooLong` を返す。
/// 超過分は `fill_buf`/`consume` で改行まで破棄するため、
/// 破棄のためにメモリを確保せず、プロトコルの同期も維持される。
fn read_request_line<R: BufRead>(reader: &mut R) -> RequestRead {
    let mut buf = Vec::new();
    // `.take()` メソッド呼び出しでは Self=R に解決されて *reader の move
    // エラーになるため、UFCS で Read::take(&mut *reader, ..) を明示する。
    let n = match std::io::Read::take(&mut *reader, (MAX_REQUEST_LINE_BYTES + 1) as u64)
        .read_until(b'\n', &mut buf)
    {
        Ok(0) | Err(_) => return RequestRead::Eof,
        Ok(n) => n,
    };
    if n <= MAX_REQUEST_LINE_BYTES {
        return match String::from_utf8(buf) {
            Ok(s) => RequestRead::Line(s),
            Err(_) => RequestRead::Eof,
        };
    }
    // 超過行: 残りを改行 (または EOF) まで無確保で破棄する。
    loop {
        let avail = match reader.fill_buf() {
            Ok(b) if b.is_empty() => break,
            Ok(b) => b,
            Err(_) => break,
        };
        match avail.iter().position(|&c| c == b'\n') {
            Some(pos) => {
                reader.consume(pos + 1);
                break;
            }
            None => {
                let len = avail.len();
                reader.consume(len);
            }
        }
    }
    RequestRead::TooLong
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let get = |name: &str| -> Option<String> {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };
    let Some(model_path) = get("--model").map(PathBuf::from) else {
        eprintln!("usage: kaname-llm-runner --mode <quarantined|privileged> --model <path>");
        return ExitCode::from(2);
    };
    let mode = get("--mode").unwrap_or_else(|| "quarantined".into());
    // D128: --seccomp 引数は受理するが、seccomp の適用は現状どこにも
    // 実装されていない (親側は渡すだけ、ここも読み捨てるだけだった —
    // 「適用は親側の責務」というコメントは相互に無責任なすれ違いだった)。
    // Linux 側は実装が揃うまで build_command が SandboxUnavailable で
    // フェイルクローズするため、この引数が届くことはない。
    let _seccomp = get("--seccomp");

    let config = match mode.as_str() {
        "privileged" => ModelConfig::privileged(),
        _ => ModelConfig::quarantined(),
    };
    let config = ModelConfig {
        model_path,
        ..config
    };

    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("ランタイム初期化失敗: {e}");
            return ExitCode::from(2);
        }
    };

    let runner = match rt.block_on(LocalLlmRunner::load(config)) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("モデルロード失敗: {e}");
            return ExitCode::from(2);
        }
    };

    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut input = std::io::BufReader::new(stdin.lock());
    let mut out = stdout.lock();
    loop {
        let line = match read_request_line(&mut input) {
            RequestRead::Line(line) => line,
            RequestRead::TooLong => {
                // 上限超過のリクエスト行。残りは破棄済みなので同期は保たれ、
                // 1 リクエスト = 1 レスポンスの契約を守るためエラー応答を返す。
                let resp = LlmResponse {
                    request_id: String::new(),
                    text: String::new(),
                    tokens_in: 0,
                    tokens_out: 0,
                    latency_ms: 0,
                    error: Some(format!(
                        "リクエスト行が上限 {MAX_REQUEST_LINE_BYTES} バイトを超過"
                    )),
                };
                match serde_json::to_string(&resp) {
                    Ok(json) => {
                        if writeln!(out, "{json}").is_err() || out.flush().is_err() {
                            break; // 親がパイプを閉じた
                        }
                        continue;
                    }
                    Err(_) => continue,
                }
            }
            RequestRead::Eof => break,
        };
        if line.trim().is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<LlmRequest>(&line) {
            Ok(req) => run_inference(&runner, &req),
            Err(e) => LlmResponse {
                request_id: String::new(),
                text: String::new(),
                tokens_in: 0,
                tokens_out: 0,
                latency_ms: 0,
                error: Some(format!("リクエストのパース失敗: {e}")),
            },
        };
        let Ok(json) = serde_json::to_string(&resp) else {
            continue;
        };
        if writeln!(out, "{json}").is_err() || out.flush().is_err() {
            break; // 親がパイプを閉じた
        }
    }
    ExitCode::SUCCESS
}

fn run_inference(runner: &std::sync::Mutex<LocalLlmRunner>, req: &LlmRequest) -> LlmResponse {
    // 最後の user メッセージがプロンプト本体、それ以前は history
    let mut history: Vec<Turn> = Vec::new();
    let mut user_message = String::new();
    for (i, m) in req.messages.iter().enumerate() {
        let role = match m.role.as_str() {
            "assistant" => Role::Assistant,
            "system" => Role::System,
            _ => Role::User,
        };
        if i == req.messages.len() - 1 && matches!(role, Role::User) {
            user_message = m.content.clone();
        } else {
            history.push(Turn {
                role,
                content: m.content.clone(),
            });
        }
    }

    let infer_req = InferenceRequest {
        system_prompt: req.system_prompt.clone(),
        user_message,
        history,
    };

    let runner = runner.lock().unwrap_or_else(|e| e.into_inner());
    match runner.infer(&infer_req) {
        Ok(r) => LlmResponse {
            request_id: req.request_id.clone(),
            text: r.text,
            tokens_in: r.tokens_in,
            tokens_out: r.tokens_out,
            latency_ms: r.latency_ms,
            error: None,
        },
        Err(e) => LlmResponse {
            request_id: req.request_id.clone(),
            text: String::new(),
            tokens_in: 0,
            tokens_out: 0,
            latency_ms: 0,
            error: Some(format!("{e}")),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufReader;

    /// 上限ちょうど (末尾改行込みで MAX バイト) の行は Line として返る。
    #[test]
    fn line_at_limit_is_returned() {
        let mut data = vec![b'x'; MAX_REQUEST_LINE_BYTES - 1];
        data.push(b'\n');
        let mut reader = BufReader::new(&data[..]);
        match read_request_line(&mut reader) {
            RequestRead::Line(s) => assert_eq!(s.len(), MAX_REQUEST_LINE_BYTES),
            _ => panic!("上限ちょうどの行が Line として返らなかった"),
        }
    }

    /// 上限を 1 バイト超える行は TooLong で、行の残りは破棄される。
    /// その後に続く正常行が正しく読めることで、プロトコル同期が
    /// 保たれていること (= 無制限読み込みも行打ち切り損失もない) を示す。
    #[test]
    fn oversized_line_is_truncated_and_next_line_is_read() {
        let mut data = vec![b'x'; MAX_REQUEST_LINE_BYTES + 1];
        data.extend_from_slice(b"junk-after-limit\n");
        data.extend_from_slice(b"second-line\n");
        let mut reader = BufReader::new(&data[..]);
        match read_request_line(&mut reader) {
            RequestRead::TooLong => {}
            _ => panic!("上限超過行が TooLong として返らなかった"),
        }
        match read_request_line(&mut reader) {
            RequestRead::Line(s) => assert_eq!(s, "second-line\n"),
            _ => panic!("超過行の後の正常行が読めなかった"),
        }
    }

    /// 改行が来ないまま上限を超えた入力でも TooLong が返り、
    /// その後 EOF で終了できる (無制限読み込みにならない) ことを示す。
    #[test]
    fn oversized_line_without_newline_terminates_at_eof() {
        let data = vec![b'x'; MAX_REQUEST_LINE_BYTES + 1024];
        let mut reader = BufReader::new(&data[..]);
        match read_request_line(&mut reader) {
            RequestRead::TooLong => {}
            _ => panic!("改行なしの上限超過行が TooLong として返らなかった"),
        }
        match read_request_line(&mut reader) {
            RequestRead::Eof => {}
            _ => panic!("EOF で Eof が返らなかった"),
        }
    }

    /// 空入力 (即 EOF) は Eof を返す。
    #[test]
    fn empty_input_is_eof() {
        let data: &[u8] = b"";
        let mut reader = BufReader::new(data);
        match read_request_line(&mut reader) {
            RequestRead::Eof => {}
            _ => panic!("空入力で Eof が返らなかった"),
        }
    }

    /// 上限以内だが改行なしの部分行 (EOF 部分行) も Line として返る —
    /// read_line と同じ契約。
    #[test]
    fn partial_line_at_eof_is_returned() {
        let data: &[u8] = b"partial-no-newline";
        let mut reader = BufReader::new(data);
        match read_request_line(&mut reader) {
            RequestRead::Line(s) => assert_eq!(s, "partial-no-newline"),
            _ => panic!("EOF 部分行が Line として返らなかった"),
        }
    }
}
