import './Summary.css';

interface SummaryProps {
  content: string;
}

export function Summary({ content }: SummaryProps) {
  return (
    <div className="summary">
      <div className="summary-header">
        <span className="summary-icon">✦</span>
        <span className="summary-label">AI Analysis</span>
      </div>
      <div className="summary-content">
        <MarkdownContent content={content} />
      </div>
    </div>
  );
}

function MarkdownContent({ content }: { content: string }) {
  const parseMarkdown = (text: string): JSX.Element[] => {
    const lines = text.split('\n');
    const elements: JSX.Element[] = [];
    let listItems: string[] = [];
    let listKey = 0;

    const flushList = () => {
      if (listItems.length > 0) {
        elements.push(
          <ul key={`list-${listKey++}`} className="md-list">
            {listItems.map((item, i) => (
              <li key={i}>{parseInline(item)}</li>
            ))}
          </ul>
        );
        listItems = [];
      }
    };

    lines.forEach((line, i) => {
      const trimmed = line.trim();

      // Headers
      if (trimmed.startsWith('### ')) {
        flushList();
        elements.push(<h4 key={i} className="md-h4">{parseInline(trimmed.slice(4))}</h4>);
      } else if (trimmed.startsWith('## ')) {
        flushList();
        elements.push(<h3 key={i} className="md-h3">{parseInline(trimmed.slice(3))}</h3>);
      } else if (trimmed.startsWith('# ')) {
        flushList();
        elements.push(<h2 key={i} className="md-h2">{parseInline(trimmed.slice(2))}</h2>);
      }
      // List items
      else if (trimmed.startsWith('- ') || trimmed.startsWith('* ')) {
        listItems.push(trimmed.slice(2));
      }
      // Numbered list
      else if (/^\d+\.\s/.test(trimmed)) {
        listItems.push(trimmed.replace(/^\d+\.\s/, ''));
      }
      // Horizontal rule
      else if (trimmed === '---' || trimmed === '***') {
        flushList();
        elements.push(<hr key={i} className="md-hr" />);
      }
      // Regular paragraph
      else if (trimmed) {
        flushList();
        elements.push(<p key={i} className="md-p">{parseInline(trimmed)}</p>);
      }
      // Empty line
      else {
        flushList();
      }
    });

    flushList();
    return elements;
  };

  const parseInline = (text: string): (string | JSX.Element)[] => {
    const parts: (string | JSX.Element)[] = [];
    let remaining = text;
    let keyIndex = 0;

    while (remaining) {
      // Bold **text**
      const boldMatch = remaining.match(/\*\*(.+?)\*\*/);
      if (boldMatch && boldMatch.index !== undefined) {
        if (boldMatch.index > 0) {
          parts.push(remaining.slice(0, boldMatch.index));
        }
        parts.push(<strong key={keyIndex++}>{boldMatch[1]}</strong>);
        remaining = remaining.slice(boldMatch.index + boldMatch[0].length);
        continue;
      }

      // Inline code `text`
      const codeMatch = remaining.match(/`([^`]+)`/);
      if (codeMatch && codeMatch.index !== undefined) {
        if (codeMatch.index > 0) {
          parts.push(remaining.slice(0, codeMatch.index));
        }
        parts.push(<code key={keyIndex++} className="md-code">{codeMatch[1]}</code>);
        remaining = remaining.slice(codeMatch.index + codeMatch[0].length);
        continue;
      }

      // No more matches
      parts.push(remaining);
      break;
    }

    return parts;
  };

  return <>{parseMarkdown(content)}</>;
}
