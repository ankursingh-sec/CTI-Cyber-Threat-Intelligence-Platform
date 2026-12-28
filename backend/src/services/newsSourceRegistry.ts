export interface NewsSourceConfig {
  id: string;
  name: string;
  url: string;
  defaultCategory: string;
  homepageUrl: string;
}

export const NEWS_SOURCES: NewsSourceConfig[] = [
  {
    id: 'cisa-advisories',
    name: 'CISA Cybersecurity Advisories',
    url: 'https://www.cisa.gov/cybersecurity-advisories/all.xml',
    defaultCategory: 'GOVERNMENT_ADVISORY',
    homepageUrl: 'https://www.cisa.gov/cybersecurity-advisories',
  },
  {
    id: 'msrc-blog',
    name: 'Microsoft Security Response Center',
    url: 'https://api.msrc.microsoft.com/update-guide/rss',
    defaultCategory: 'VULNERABILITY',
    homepageUrl: 'https://msrc.microsoft.com',
  },
  {
    id: 'cisco-talos',
    name: 'Cisco Talos Intelligence',
    url: 'https://blog.talosintelligence.com/feeds/posts/default',
    defaultCategory: 'MALWARE',
    homepageUrl: 'https://blog.talosintelligence.com',
  },
  {
    id: 'unit42',
    name: 'Palo Alto Networks Unit 42',
    url: 'https://unit42.paloaltonetworks.com/feed/',
    defaultCategory: 'THREAT_ACTOR',
    homepageUrl: 'https://unit42.paloaltonetworks.com',
  },
  {
    id: 'google-threat-intel',
    name: 'Google Threat Intelligence',
    url: 'https://cloud.google.com/blog/topics/threat-intelligence/rss/',
    defaultCategory: 'THREAT_ACTOR',
    homepageUrl: 'https://cloud.google.com/blog/topics/threat-intelligence',
  },
  {
    id: 'the-hacker-news',
    name: 'The Hacker News',
    url: 'https://feeds.feedburner.com/TheHackersNews',
    defaultCategory: 'GENERAL',
    homepageUrl: 'https://thehackernews.com',
  },
  {
    id: 'bleeping-computer',
    name: 'BleepingComputer News',
    url: 'https://www.bleepingcomputer.com/feed/',
    defaultCategory: 'RANSOMWARE',
    homepageUrl: 'https://www.bleepingcomputer.com',
  },
  {
    id: 'security-week',
    name: 'SecurityWeek Intelligence',
    url: 'https://www.securityweek.com/feed/',
    defaultCategory: 'GENERAL',
    homepageUrl: 'https://www.securityweek.com',
  },
];
