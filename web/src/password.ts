// パスワードの決まり。サーバー (crates/hell-mon/src/auth.rs の check_password) と README と揃える

export const MIN_PASSWORD_CHARS = 8;
export const MAX_PASSWORD_CHARS = 128;

/** 入力欄の下に出す短い説明 */
export const PASSWORD_HINT = `${MIN_PASSWORD_CHARS}〜${MAX_PASSWORD_CHARS} 文字。英数字、記号、空白、日本語などが使える (改行やタブは使えない)`;

/** 文字数。サーバーと同じく Unicode の文字 (コードポイント) で数える。絵文字も 1 文字 */
export function passwordLength(password: string): number {
  return Array.from(password).length;
}

/** 決まりに合わないときは理由を、合うときは null を返す */
export function passwordProblem(password: string): string | null {
  const n = passwordLength(password);
  if (n < MIN_PASSWORD_CHARS) return `あと ${MIN_PASSWORD_CHARS - n} 文字必要です (${n} 文字)。`;
  if (n > MAX_PASSWORD_CHARS) return `${MAX_PASSWORD_CHARS} 文字までです (${n} 文字)。`;
  if (/[\u0000-\u001f\u007f-\u009f]/.test(password)) return "改行やタブなどの制御文字は使えません。";
  return null;
}
