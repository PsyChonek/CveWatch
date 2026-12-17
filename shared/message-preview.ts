// The message-text preview in the route editor, styled the way the target channel shows it.
// The result is a list of spans with at most one style each, rendered as elements by the
// editor, never as HTML, so nothing in a template can turn into live markup in our page.
//
// This mirrors the common markup of each service, not every rule of it. Slack reads mrkdwn
// (`*bold*`, `_italic_`, `~strike~`, `` `code` ``, only at word edges). Discord and Teams read
// markdown (`**bold**`, `*italic*` or `_italic_`, `~~strike~~`, `` `code` ``, backslash escapes).
// Telegram and webhooks get the text as typed: the server escapes Telegram's HTML, and a
// webhook carries plain text.

import type { ChannelType } from './types'

export type PreviewStyle = 'bold' | 'italic' | 'strike' | 'code'

export interface PreviewSpan {
  text: string
  style?: PreviewStyle
}

type Dialect = 'slack' | 'markdown' | 'plain'

const dialects: Record<ChannelType, Dialect> = {
  slack: 'slack',
  discord: 'markdown',
  teams: 'markdown',
  telegram: 'plain',
  webhook: 'plain',
}

// Each group is one style; the first group that matched decides it.
const slackPattern = /`([^`\n]+)`|(?<![\w*])\*(?=\S)([^*\n]+?)(?<=\S)\*(?![\w*])|(?<![\w_])_(?=\S)([^_\n]+?)(?<=\S)_(?![\w_])|(?<![\w~])~(?=\S)([^~\n]+?)(?<=\S)~(?![\w~])/g
const slackStyles: PreviewStyle[] = ['code', 'bold', 'italic', 'strike']

const markdownEscape = /\\([\\`*_~|>[\]])/g
const markdownPattern = /\\([\\`*_~|>[\]])|`([^`\n]+)`|\*\*(?=\S)(.+?)(?<=\S)\*\*|__(?=\S)(.+?)(?<=\S)__|~~(?=\S)(.+?)(?<=\S)~~|\*(?=\S)([^*\n]+?)(?<=\S)\*|(?<!\w)_(?=\S)([^_\n]+?)(?<=\S)_(?!\w)/g
// The first group is an escaped character and has no style.
const markdownStyles: (PreviewStyle | undefined)[] = [undefined, 'code', 'bold', 'bold', 'strike', 'italic', 'italic']

function scan(text: string, pattern: RegExp, styles: (PreviewStyle | undefined)[], unescape: (s: string) => string): PreviewSpan[] {
  const spans: PreviewSpan[] = []
  const plain = (s: string) => {
    if (!s) return
    const last = spans.at(-1)
    if (last && !last.style) last.text += s
    else spans.push({ text: s })
  }
  let at = 0
  for (const match of text.matchAll(pattern)) {
    plain(unescape(text.slice(at, match.index)))
    const group = match.slice(1).findIndex(g => g !== undefined)
    const style = styles[group]
    const inner = match[group + 1]!
    if (style) spans.push({ text: style === 'code' ? inner : unescape(inner), style })
    else plain(inner)
    at = match.index + match[0].length
  }
  plain(unescape(text.slice(at)))
  return spans
}

export function previewSpans(text: string, channelType: ChannelType): PreviewSpan[] {
  switch (dialects[channelType]) {
    case 'slack':
      return scan(text, slackPattern, slackStyles, s => s)
    case 'markdown':
      return scan(text, markdownPattern, markdownStyles, s => s.replace(markdownEscape, '$1'))
    default:
      return text ? [{ text }] : []
  }
}
