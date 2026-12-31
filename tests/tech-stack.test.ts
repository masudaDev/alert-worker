import { describe, expect, it } from 'vitest';
import {
  isAzureRegionRelevant,
  matchAzureServices,
  matchGhsaPackage,
  matchM365Services,
  matchTechKeywords,
} from '../src/config/tech-stack';

describe('tech-stack matchers', () => {
  it('matches backend/frontend/database keywords', () => {
    expect(matchTechKeywords('Critical RCE in Spring Boot 3.3')).toContain('Spring Boot');
    expect(matchTechKeywords('PostgreSQL privilege escalation vulnerability')).toContain(
      'PostgreSQL',
    );
    expect(matchTechKeywords('OpenJDK 21 security update')).toContain('Java');
    expect(matchTechKeywords('WordPress plugin XSS')).toEqual([]);
  });

  it('matches GHSA packages accurately', () => {
    expect(matchGhsaPackage('maven', 'org.springframework.boot:spring-boot-starter-web')).toEqual([
      'Spring Boot',
    ]);
    expect(matchGhsaPackage('npm', '@angular/core')).toEqual(['Angular']);
    expect(matchGhsaPackage('npm', 'react-dom')).toEqual(['React']);
    expect(matchGhsaPackage('npm', 'react-router')).toEqual([]);
    expect(matchGhsaPackage('pip', 'django')).toEqual([]);
  });

  it('filters Azure services and regions correctly', () => {
    expect(matchAzureServices('App Service and Key Vault connectivity issue')).toEqual(
      expect.arrayContaining(['Azure Web Apps', 'Azure Key Vault']),
    );
    expect(matchAzureServices('Microsoft Entra ID sign-in failures')).toContain(
      'Microsoft Entra ID',
    );

    expect(isAzureRegionRelevant('Issue in Japan East affecting Functions')).toBe(true);
    expect(isAzureRegionRelevant('Global authentication issue in Entra ID')).toBe(true);
    expect(isAzureRegionRelevant('Intermittent error on Storage Accounts')).toBe(true);
    expect(isAzureRegionRelevant('Outage isolated to East US and West Europe')).toBe(false);
    expect(isAzureRegionRelevant('Issue affecting East US and Japan West')).toBe(true);
  });

  it('filters Microsoft 365 target services (Outlook, Teams, Excel, SharePoint)', () => {
    expect(matchM365Services('Exchange Online mail delivery delays')).toContain('Outlook');
    expect(matchM365Services('Users cannot join Microsoft Teams meetings')).toContain(
      'Microsoft Teams',
    );
    expect(matchM365Services('Microsoft 365 Apps Excel crashes on open')).toContain('Excel');
    expect(matchM365Services('SharePoint Online document library unavailable')).toContain(
      'SharePoint',
    );
    expect(matchM365Services('Viva Engage feed loading slowly')).toEqual([]);
  });
});
