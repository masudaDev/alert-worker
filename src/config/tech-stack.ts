/**
 * 監視対象となる技術スタック・クラウドサービス定義および 1 次フィルタ判定モジュール。
 *
 * - 利用バージョンを絞り込みたい場合は `TECH_STACK_PROFILE` 内の各 `versions` を編集する
 * - システム全体で共有する URL・制限値・Cron 式などは `src/config/constants.ts` で管理する
 */

export interface TechStackEntry {
  /** 表示名・識別名 */
  name: string;
  category: 'Backend' | 'Frontend' | 'Database';
  /**
   * 利用バージョン一覧。
   * - 指定例: ["21"], ["3.3.x", "3.4.x"], ["16.4"]
   * - 未確認・全バージョン監視したい場合は null（または空配列）のままにする
   */
  versions: string[] | null;
  /** OSV.dev API 照会用のエコシステム＆パッケージ定義 */
  osvPackages?: Array<{
    ecosystem: 'Maven' | 'npm';
    name: string;
  }>;
  /** GitHub Advisory Database (GHSA) 1次フィルタ用（ecosystem + パッケージ名プレフィックス） */
  ghsaMatchers?: Array<{
    ecosystem: 'maven' | 'npm';
    packagePrefix: string;
  }>;
  /** RSS / JVN などのテキスト検索用キーワード（大文字小文字無視） */
  keywords: string[];
}

export interface CloudServiceEntry {
  name: string;
  aliases: string[];
}

/**
 * =====================================================================
 * ★ 監視対象技術スタック（バージョン確定後、各 `versions` を編集してください）
 * =====================================================================
 * 例:
 *   versions: ['21'],             // Java 21 のみ
 *   versions: ['3.3.x', '3.4.x'], // Spring Boot 3.3系・3.4系
 *   versions: null,               // バージョン未指定（全バージョン対象）
 */
export const TECH_STACK_PROFILE: TechStackEntry[] = [
  // --- Backend ---
  {
    name: 'Java',
    category: 'Backend',
    versions: null, // TODO: 例 ['17', '21']
    keywords: ['openjdk', 'oracle java', 'java se', 'jdk', 'temurin', 'corretto'],
  },
  {
    name: 'Spring Boot',
    category: 'Backend',
    versions: null, // TODO: 例 ['3.3.x', '3.4.x']
    osvPackages: [
      { ecosystem: 'Maven', name: 'org.springframework.boot:spring-boot' },
      { ecosystem: 'Maven', name: 'org.springframework.boot:spring-boot-starter-web' },
    ],
    ghsaMatchers: [{ ecosystem: 'maven', packagePrefix: 'org.springframework.boot:' }],
    keywords: ['spring boot', 'spring-boot', 'spring framework'],
  },
  {
    name: 'Spring Security',
    category: 'Backend',
    versions: null, // TODO: 例 ['6.3.x', '6.4.x']
    osvPackages: [
      { ecosystem: 'Maven', name: 'org.springframework.security:spring-security-core' },
      { ecosystem: 'Maven', name: 'org.springframework.security:spring-security-web' },
    ],
    ghsaMatchers: [{ ecosystem: 'maven', packagePrefix: 'org.springframework.security:' }],
    keywords: ['spring security', 'spring-security'],
  },
  {
    name: 'MyBatis',
    category: 'Backend',
    versions: null, // TODO: 例 ['3.5.x']
    osvPackages: [
      { ecosystem: 'Maven', name: 'org.mybatis:mybatis' },
      { ecosystem: 'Maven', name: 'org.mybatis.spring.boot:mybatis-spring-boot-starter' },
    ],
    ghsaMatchers: [
      { ecosystem: 'maven', packagePrefix: 'org.mybatis:' },
      { ecosystem: 'maven', packagePrefix: 'org.mybatis.spring.boot:' },
    ],
    keywords: ['mybatis'],
  },
  {
    name: 'Node.js',
    category: 'Backend',
    versions: null, // TODO: 例 ['20.x', '22.x']
    keywords: ['node.js', 'nodejs'],
  },

  // --- Frontend ---
  {
    name: 'TypeScript',
    category: 'Frontend',
    versions: null, // TODO: 例 ['5.x']
    osvPackages: [{ ecosystem: 'npm', name: 'typescript' }],
    ghsaMatchers: [{ ecosystem: 'npm', packagePrefix: 'typescript' }],
    keywords: ['typescript'],
  },
  {
    name: 'React',
    category: 'Frontend',
    versions: null, // TODO: 例 ['18.x', '19.x']
    osvPackages: [
      { ecosystem: 'npm', name: 'react' },
      { ecosystem: 'npm', name: 'react-dom' },
    ],
    ghsaMatchers: [
      { ecosystem: 'npm', packagePrefix: 'react' },
      { ecosystem: 'npm', packagePrefix: 'react-dom' },
    ],
    keywords: ['react-dom', 'react server components', 'reactjs', 'react.js'],
  },
  {
    name: 'Angular',
    category: 'Frontend',
    versions: null, // TODO: 例 ['18.x', '19.x']
    osvPackages: [
      { ecosystem: 'npm', name: '@angular/core' },
      { ecosystem: 'npm', name: '@angular/common' },
      { ecosystem: 'npm', name: '@angular/compiler' },
      { ecosystem: 'npm', name: '@angular/router' },
    ],
    ghsaMatchers: [{ ecosystem: 'npm', packagePrefix: '@angular/' }],
    keywords: ['angular', '@angular/'],
  },

  // --- Database ---
  {
    name: 'PostgreSQL',
    category: 'Database',
    versions: null, // TODO: 例 ['16.x']
    keywords: ['postgresql', 'postgres'],
  },
];

/**
 * =====================================================================
 * Azure 監視対象プロファイル
 * =====================================================================
 */
export const AZURE_TARGET_REGIONS = [
  'Japan East',
  'Japan West',
  'Global',
] as const;

export const AZURE_REGION_KEYWORDS = [
  'japan east',
  'japan west',
  'japan',
  'global',
  'all regions',
  'multiple regions',
  'worldwide',
  'east asia', // 広域波及の確認用（AI側で最終判定）
];

/** 対象外と明確に判断できる海外リージョン名（本文にリージョン指定があり、かつ対象リージョンを含まない場合に除外） */
const KNOWN_NON_TARGET_AZURE_REGIONS = [
  'east us',
  'west us',
  'central us',
  'north central us',
  'south central us',
  'west central us',
  'canada central',
  'canada east',
  'brazil south',
  'north europe',
  'west europe',
  'uk south',
  'uk west',
  'france central',
  'germany west central',
  'switzerland north',
  'sweden central',
  'norway east',
  'australia east',
  'australia southeast',
  'central india',
  'south india',
  'west india',
  'southeast asia',
  'korea central',
  'korea south',
  'uae north',
  'south africa north',
  'qatar central',
  'poland central',
  'italy north',
  'spain central',
  'israel central',
  'mexico central',
];

export const AZURE_TARGET_SERVICES: CloudServiceEntry[] = [
  { name: 'Azure Web Apps', aliases: ['app service', 'web apps', 'web app'] },
  { name: 'Azure Functions', aliases: ['azure functions', 'function app', 'functions'] },
  { name: 'Azure Logic Apps', aliases: ['logic apps', 'logic app'] },
  {
    name: 'Microsoft Entra ID',
    aliases: ['entra id', 'microsoft entra', 'azure active directory', 'azure ad', 'aad'],
  },
  {
    name: 'Azure DevOps',
    aliases: ['azure devops', 'azure pipelines', 'azure repos', 'azure boards', 'azure artifacts'],
  },
  {
    name: 'Azure Database for PostgreSQL',
    aliases: ['database for postgresql', 'azure postgresql', 'postgresql flexible server'],
  },
  { name: 'Azure Key Vault', aliases: ['key vault', 'keyvault'] },
  {
    name: 'Azure Storage',
    aliases: ['azure storage', 'storage accounts', 'blob storage', 'queue storage', 'table storage', 'azure files'],
  },
];

/** Azure DevOps Status API の対象 Geography ID */
export const AZURE_DEVOPS_TARGET_GEOGRAPHIES = ['JP', 'GLOBAL', 'APAC'];

/**
 * =====================================================================
 * Microsoft 365 (Office 365) 監視対象プロファイル
 * =====================================================================
 */
export const M365_TARGET_SERVICES: CloudServiceEntry[] = [
  {
    name: 'Outlook',
    aliases: ['outlook', 'exchange online', 'outlook on the web', 'outlook.com', 'mail'],
  },
  {
    name: 'Microsoft Teams',
    aliases: ['microsoft teams', 'teams'],
  },
  {
    name: 'Excel',
    aliases: [
      'excel',
      'excel for the web',
      'microsoft 365 apps',
      'microsoft 365 for the web',
      'office for the web',
      'microsoft 365 suite',
      'office 365',
    ],
  },
  {
    name: 'SharePoint',
    aliases: ['sharepoint', 'sharepoint online', 'onedrive for business'],
  },
];

/**
 * テキストが監視対象技術スタックのキーワードに一致するかを判定（1次フィルタ）
 */
export function matchTechKeywords(text: string): string[] {
  const lower = text.toLowerCase();
  const matched = new Set<string>();

  for (const stack of TECH_STACK_PROFILE) {
    for (const kw of stack.keywords) {
      if (lower.includes(kw.toLowerCase())) {
        matched.add(stack.name);
        break;
      }
    }
  }
  return [...matched];
}

/**
 * GHSA のエコシステム＆パッケージ名が監視対象に一致するか判定
 */
export function matchGhsaPackage(ecosystem: string, packageName: string): string[] {
  const eco = ecosystem.toLowerCase();
  const pkg = packageName.toLowerCase();
  const matched = new Set<string>();

  for (const stack of TECH_STACK_PROFILE) {
    if (!stack.ghsaMatchers) continue;
    for (const m of stack.ghsaMatchers) {
      if (m.ecosystem !== eco) continue;
      // プレフィックスが ':' や '/' で終わる場合は前方一致、それ以外は完全一致
      const prefix = m.packagePrefix.toLowerCase();
      const isMatch =
        prefix.endsWith(':') || prefix.endsWith('/') ? pkg.startsWith(prefix) : pkg === prefix;
      if (isMatch) {
        matched.add(stack.name);
      }
    }
  }
  return [...matched];
}

/**
 * Azure 障害テキストの対象サービス一致を判定（1次フィルタ）
 */
export function matchAzureServices(text: string): string[] {
  const lower = text.toLowerCase();
  const matched = new Set<string>();
  for (const svc of AZURE_TARGET_SERVICES) {
    if (svc.aliases.some((alias) => lower.includes(alias))) {
      matched.add(svc.name);
    }
  }
  return [...matched];
}

/**
 * Azure 障害テキストが対象リージョン（Japan East / Japan West / Global またはリージョン指定なし）か判定
 */
export function isAzureRegionRelevant(text: string): boolean {
  const lower = text.toLowerCase();
  if (AZURE_REGION_KEYWORDS.some((kw) => lower.includes(kw))) {
    return true;
  }
  // 他の特定海外リージョンのみ明記されている場合は除外
  const mentionsOtherRegion = KNOWN_NON_TARGET_AZURE_REGIONS.some((r) => lower.includes(r));
  return !mentionsOtherRegion;
}

/**
 * Microsoft 365 障害テキストの対象サービス一致を判定（1次フィルタ）
 */
export function matchM365Services(text: string): string[] {
  const lower = text.toLowerCase();
  const matched = new Set<string>();
  for (const svc of M365_TARGET_SERVICES) {
    if (svc.aliases.some((alias) => lower.includes(alias))) {
      matched.add(svc.name);
    }
  }
  return [...matched];
}

/**
 * Gemini プロンプト埋め込み用の技術スタック一覧テキストを生成
 */
export function formatTechStackForPrompt(): string {
  return TECH_STACK_PROFILE.map((s) => {
    const ver =
      s.versions && s.versions.length > 0
        ? `利用バージョン: ${s.versions.join(', ')}`
        : '利用バージョン: 未指定（全バージョンを監視対象）';
    return `- [${s.category}] ${s.name} (${ver})`;
  }).join('\n');
}

/**
 * Gemini プロンプト埋め込み用のクラウド監視対象（Azure / Microsoft 365）一覧テキストを生成
 */
export function formatCloudTargetsForPrompt(): string {
  const azureServices = AZURE_TARGET_SERVICES.map((s) => s.name).join(', ');
  const m365Services = M365_TARGET_SERVICES.map((s) => s.name).join(', ');
  return [
    '### Microsoft Azure',
    `- 対象リージョン: ${AZURE_TARGET_REGIONS.join(', ')}（リージョン記載なしの広域障害も含む）`,
    `- 対象サービス: ${azureServices}`,
    '',
    '### Microsoft 365 (Office 365)',
    `- 対象サービス: ${m365Services}（Exchange Online は Outlook、Microsoft 365 Apps / Office for the web は Excel の影響範囲として含める）`,
  ].join('\n');
}
