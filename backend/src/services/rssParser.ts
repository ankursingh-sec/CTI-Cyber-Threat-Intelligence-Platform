import Parser from 'rss-parser';

export interface RawNewsArticle {
  title: string;
  link: string;
  summary: string;
  content?: string;
  publishedAt: Date;
  author?: string;
  imageUrl?: string;
}

const parser = new Parser({
  timeout: 8000, // 8-second timeout per feed to avoid blocking
  headers: {
    'User-Agent': 'SOC-Sentinel-CTI-Bot/2.4 (+https://cyber-soc.io)',
    'Accept': 'application/rss+xml, application/xml, text/xml; q=0.9, */*; q=0.8',
  },
  customFields: {
    item: [
      ['media:content', 'mediaContent'],
      ['enclosure', 'enclosure'],
      ['content:encoded', 'contentEncoded'],
    ],
  },
});

function stripHtml(html: string): string {
  if (!html) return '';
  return html
    .replace(/<script[^>]*>([\s\S]*?)<\/script>/gi, '')
    .replace(/<style[^>]*>([\s\S]*?)<\/style>/gi, '')
    .replace(/<[^>]+>/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function extractImage(item: any): string | undefined {
  if (item.enclosure?.url && /\.(jpg|jpeg|png|gif|webp)/i.test(item.enclosure.url)) {
    return item.enclosure.url;
  }
  if (item.mediaContent?.$?.url) {
    return item.mediaContent.$.url;
  }
  if (item.contentEncoded || item.content) {
    const match = (item.contentEncoded || item.content).match(/<img[^>]+src=["']([^"']+)["']/i);
    if (match && match[1]) {
      return match[1];
    }
  }
  return undefined;
}

export async function parseRssFeed(feedUrl: string): Promise<RawNewsArticle[]> {
  try {
    const feed = await parser.parseURL(feedUrl);
    const articles: RawNewsArticle[] = [];

    for (const item of feed.items || []) {
      if (!item.title || !item.link) continue;

      const title = stripHtml(item.title);
      const rawSummary = item.contentSnippet || item.summary || item.content || item.contentEncoded || '';
      const summary = stripHtml(rawSummary).slice(0, 500); // Clean summary preview
      const content = item.contentEncoded || item.content ? stripHtml(item.contentEncoded || item.content || '') : undefined;
      const imageUrl = extractImage(item);
      const author = item.creator || (item as any).author || undefined;

      let publishedAt = new Date();
      if (item.pubDate || item.isoDate) {
        const parsedDate = new Date(item.pubDate || item.isoDate || '');
        if (!isNaN(parsedDate.getTime())) {
          publishedAt = parsedDate;
        }
      }

      articles.push({
        title,
        link: item.link.trim(),
        summary: summary || title,
        content,
        publishedAt,
        author,
        imageUrl,
      });
    }

    return articles;
  } catch (error) {
    console.warn(`[RSS Parser Warning] Failed to parse feed at ${feedUrl}:`, error instanceof Error ? error.message : error);
    return [];
  }
}
