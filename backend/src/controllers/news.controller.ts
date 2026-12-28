import { Request, Response } from 'express';
import * as newsService from '../services/news.service.js';

export async function getNews(req: Request, res: Response) {
  try {
    const { page, limit, search, source, category, cve, threatActor, malware } = req.query;

    const result = await newsService.getNewsArticles({
      page: page ? parseInt(page as string, 10) : 1,
      limit: limit ? parseInt(limit as string, 10) : 20,
      search: search as string,
      source: source as string,
      category: category as string,
      cve: cve as string,
      threatActor: threatActor as string,
      malware: malware as string,
    });

    res.json({
      success: true,
      data: result.articles,
      pagination: result.pagination,
      message: 'News articles retrieved successfully',
    });
  } catch (error) {
    console.error('❌ Error fetching news:', error);
    res.status(500).json({
      success: false,
      error: {
        code: 'INTERNAL_ERROR',
        message: error instanceof Error ? error.message : 'Failed to fetch news articles',
      },
    });
  }
}

export async function getNewsById(req: Request, res: Response) {
  try {
    const id = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;
    const article = await newsService.getNewsArticleById(id);

    if (!article) {
      return res.status(404).json({
        success: false,
        error: { code: 'NOT_FOUND', message: 'News article not found' },
      });
    }

    res.json({
      success: true,
      data: article,
      message: 'News article details retrieved successfully',
    });
  } catch (error) {
    console.error('❌ Error fetching news article by ID:', error);
    res.status(500).json({
      success: false,
      error: {
        code: 'INTERNAL_ERROR',
        message: error instanceof Error ? error.message : 'Failed to fetch news article',
      },
    });
  }
}

export async function refreshNews(req: Request, res: Response) {
  try {
    const result = await newsService.syncNewsFeeds();
    res.json({
      success: true,
      data: result,
      message: `Feeds synchronized successfully. Processed ${result.totalIngested} items (${result.totalNew} new articles added).`,
    });
  } catch (error) {
    console.error('❌ Error refreshing news feeds:', error);
    res.status(500).json({
      success: false,
      error: {
        code: 'SYNC_ERROR',
        message: error instanceof Error ? error.message : 'Failed to synchronize news feeds',
      },
    });
  }
}

export async function getNewsAISummary(req: Request, res: Response) {
  try {
    const id = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;
    const summary = await newsService.generateNewsAISummary(id);
    res.json({
      success: true,
      data: summary,
      message: 'AI threat briefing generated successfully',
    });
  } catch (error) {
    console.error('❌ Error generating news AI summary:', error);
    res.status(500).json({
      success: false,
      error: {
        code: 'AI_SUMMARY_ERROR',
        message: error instanceof Error ? error.message : 'Failed to generate AI summary',
      },
    });
  }
}
