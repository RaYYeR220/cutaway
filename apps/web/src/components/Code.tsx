import { Fragment, useMemo, type ReactNode } from "react";
import { CopyButton } from "./ui";

const KEYWORDS: Record<"sol" | "ts", Set<string>> = {
  sol: new Set(
    "pragma solidity import contract interface is function external public internal private view pure returns return if else revert error event emit memory calldata storage bytes bytes32 bool address string uint256 uint64 uint8 constant immutable new for override using".split(
      " ",
    ),
  ),
  ts: new Set("import from export const let await async function return if else new type interface of".split(" ")),
};

/** A deliberately small highlighter: comments, strings, numbers, keywords, calls. */
function highlight(src: string, lang: "sol" | "ts"): ReactNode[] {
  const re = /(\/\/[^\n]*|\/\*[\s\S]*?\*\/)|("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`(?:[^`\\]|\\.)*`)|\b(0x[0-9a-fA-F]+|\d[\d_]*)\b|([A-Za-z_$][\w$]*)/g;
  const out: ReactNode[] = [];
  let last = 0;
  let m: RegExpExecArray | null;
  let i = 0;
  while ((m = re.exec(src))) {
    if (m.index > last) out.push(src.slice(last, m.index));
    const [tok, com, str, num, word] = m;
    if (com) out.push(<span key={i++} className="tok-c">{com}</span>);
    else if (str) out.push(<span key={i++} className="tok-s">{str}</span>);
    else if (num) out.push(<span key={i++} className="tok-n">{num}</span>);
    else if (word && KEYWORDS[lang].has(word)) out.push(<span key={i++} className="tok-k">{word}</span>);
    else if (word && /^[A-Z]/.test(word)) out.push(<span key={i++} className="tok-t">{word}</span>);
    else if (word && src[m.index + word.length] === "(") out.push(<span key={i++} className="tok-f">{word}</span>);
    else out.push(<Fragment key={i++}>{tok}</Fragment>);
    last = m.index + tok.length;
  }
  if (last < src.length) out.push(src.slice(last));
  return out;
}

export function Code({ code, lang, file, note }: { code: string; lang: "sol" | "ts"; file: string; note?: string }) {
  const nodes = useMemo(() => highlight(code.trim(), lang), [code, lang]);
  return (
    <figure className="code">
      <figcaption className="code-head">
        <span className="file">{file}</span>
        <span style={{ display: "inline-flex", alignItems: "center", gap: 10 }}>
          {note && <span>{note}</span>}
          <CopyButton text={code.trim()} label={`Copy ${file}`} />
        </span>
      </figcaption>
      <pre tabIndex={0}>
        <code>{nodes}</code>
      </pre>
    </figure>
  );
}
