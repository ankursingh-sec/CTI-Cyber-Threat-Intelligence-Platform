import { fetchMitreStixData, importMitreStixData } from '../services/mitreImporter.js';
import { logger } from '../utils/logger.js';

async function main() {
  const sourcePathOrUrl = process.argv[2];
  try {
    logger.info('Starting MITRE ATT&CK STIX synchronization script...');
    const stixData = await fetchMitreStixData(sourcePathOrUrl);
    const stats = await importMitreStixData(stixData);
    console.log('\n==================================================');
    console.log('MITRE ATT&CK STIX Synchronization Successful!');
    console.log(`- Techniques:      ${stats.techniquesCount}`);
    console.log(`- Sub-techniques:  ${stats.subTechniquesCount}`);
    console.log(`- Groups/Actors:   ${stats.groupsCount}`);
    console.log(`- Software/Tools:  ${stats.softwareCount}`);
    console.log(`- Relationships:   ${stats.relationshipsCount}`);
    console.log(`- Duration:        ${(stats.durationMs / 1000).toFixed(2)}s`);
    console.log('==================================================\n');
    process.exit(0);
  } catch (error: any) {
    logger.error('MITRE ATT&CK STIX synchronization script failed:', error);
    console.error('Sync failed:', error.message || error);
    process.exit(1);
  }
}

main();
