/**
 * Zero-XSS Markdown-to-DOM renderer.
 * Constructs DOM nodes strictly via createElement + textContent (no innerHTML).
 * Only permits http:// and https:// hyperlinks.
 */

function isSafeHttpUrl(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

function appendInlineNodes(parent, text) {
  let idx = 0;
  const len = text.length;

  while (idx < len) {
    // Inline code: `code`
    if (text[idx] === '`') {
      const close = text.indexOf('`', idx + 1);
      if (close !== -1) {
        const code = document.createElement('code');
        code.textContent = text.slice(idx + 1, close);
        parent.appendChild(code);
        idx = close + 1;
        continue;
      }
    }

    // Bold: **text**
    if (text.startsWith('**', idx)) {
      const close = text.indexOf('**', idx + 2);
      if (close !== -1 && close > idx + 2) {
        const strong = document.createElement('strong');
        strong.textContent = text.slice(idx + 2, close);
        parent.appendChild(strong);
        idx = close + 2;
        continue;
      }
    }

    // Markdown link: [label](https://...)
    if (text[idx] === '[') {
      const closeBracket = text.indexOf(']', idx + 1);
      if (closeBracket !== -1 && text[closeBracket + 1] === '(') {
        const closeParen = text.indexOf(')', closeBracket + 2);
        if (closeParen !== -1) {
          const label = text.slice(idx + 1, closeBracket);
          const href = text.slice(closeBracket + 2, closeParen).trim();
          if (label && isSafeHttpUrl(href)) {
            const anchor = document.createElement('a');
            anchor.textContent = label;
            anchor.href = href;
            anchor.target = '_blank';
            anchor.rel = 'noopener noreferrer';
            parent.appendChild(anchor);
            idx = closeParen + 1;
            continue;
          }
        }
      }
    }

    // Plain text slice up to the next candidate token
    const nextSpecial = findNextSpecial(text, idx + 1);
    parent.appendChild(document.createTextNode(text.slice(idx, nextSpecial)));
    idx = nextSpecial;
  }
}

function findNextSpecial(text, startIdx) {
  let pos = text.length;
  for (const ch of ['`', '*', '[']) {
    const found = text.indexOf(ch, startIdx);
    if (found !== -1 && found < pos) {
      pos = found;
    }
  }
  return pos;
}

function createCodeBlock(lines) {
  const pre = document.createElement('pre');
  const code = document.createElement('code');
  code.textContent = lines.join('\n');
  pre.appendChild(code);
  return pre;
}

function renderHeading(line) {
  let level = 0;
  while (level < 3 && line[level] === '#') {
    level += 1;
  }
  if (level === 0 || line[level] !== ' ') {
    return null;
  }
  const el = document.createElement(`h${Math.min(level + 2, 5)}`);
  appendInlineNodes(el, line.slice(level + 1).trim());
  return el;
}

export function renderSafeMarkdown(text) {
  const fragment = document.createDocumentFragment();
  const lines = String(text ?? '').replaceAll('\r\n', '\n').split('\n');

  let i = 0;
  while (i < lines.length) {
    const line = lines[i];

    // Fenced code block
    if (line.startsWith('```')) {
      const codeLines = [];
      i += 1;
      while (i < lines.length && !lines[i].startsWith('```')) {
        codeLines.push(lines[i]);
        i += 1;
      }
      fragment.appendChild(createCodeBlock(codeLines));
      i += 1;
      continue;
    }

    if (line.trim().length === 0) {
      i += 1;
      continue;
    }

    const heading = renderHeading(line);
    if (heading) {
      fragment.appendChild(heading);
      i += 1;
      continue;
    }

    // Unordered list
    if (line.startsWith('- ') || line.startsWith('* ')) {
      const ul = document.createElement('ul');
      while (i < lines.length && (lines[i].startsWith('- ') || lines[i].startsWith('* '))) {
        const li = document.createElement('li');
        appendInlineNodes(li, lines[i].slice(2).trim());
        ul.appendChild(li);
        i += 1;
      }
      fragment.appendChild(ul);
      continue;
    }

    // Paragraph
    const p = document.createElement('p');
    appendInlineNodes(p, line);
    fragment.appendChild(p);
    i += 1;
  }

  return fragment;
}
