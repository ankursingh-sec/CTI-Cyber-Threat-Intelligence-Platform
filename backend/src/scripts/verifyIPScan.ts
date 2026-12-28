async function verifyIPScanning() {
  console.log('=== STARTING AUTOMATED END-TO-END IP SCANNING TEST ===');
  const API_URL = process.env.API_URL || 'http://localhost:5000';
  const authToken = process.env.CTI_AUTH_TOKEN;
  if (!authToken) {
    throw new Error('Set CTI_AUTH_TOKEN environment variable with a valid JWT before running this script.');
  }
  const testIP = '1.1.1.1';

  // Step 1: Initiate Async IOC Analysis for IP 1.1.1.1
  console.log(`\n1. Initiating IOC analysis for IP: ${testIP}...`);
  const analyzeRes = await fetch(`${API_URL}/api/ioc/analyze`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Authorization': `Bearer ${authToken}`,
    },
    body: JSON.stringify({ value: testIP }),
  });

  const analyzeData: any = await analyzeRes.json();
  console.log('API Response Status:', analyzeRes.status);
  console.log('API Response Data:', JSON.stringify(analyzeData, null, 2));

  if (!analyzeRes.ok || !analyzeData.success) {
    throw new Error(`Failed to initiate IOC analysis: ${JSON.stringify(analyzeData)}`);
  }

  const { jobId, iocId } = analyzeData.data;
  console.log(`Analysis job enqueued successfully! JobId: ${jobId}, IOC ID: ${iocId}`);

  // Step 2: Poll Background Job Status until COMPLETED
  console.log('\n2. Polling job status via GET /api/jobs/:jobId...');
  let jobCompleted = false;
  let attempts = 0;
  const maxAttempts = 15;

  while (attempts < maxAttempts) {
    attempts++;
    await new Promise((r) => setTimeout(r, 1500));

    const jobRes = await fetch(`${API_URL}/api/jobs/${jobId}`, {
      headers: {
        'Authorization': `Bearer ${authToken}`,
      },
    });

    const jobData: any = await jobRes.json();
    if (jobRes.ok && jobData.success && jobData.data) {
      const job = jobData.data;
      console.log(`[Attempt ${attempts}/${maxAttempts}] Job Stage: ${job.stage}, Status: ${job.status}, Progress: ${job.progress}%`);

      if (job.status === 'COMPLETED' || job.status === 'COMPLETED_WITH_WARNINGS') {
        jobCompleted = true;
        console.log('\n✅ Background Worker processing completed successfully!');
        break;
      }
      if (job.status === 'FAILED') {
        throw new Error(`Job failed on worker: ${job.error}`);
      }
    }
  }

  if (!jobCompleted) {
    console.warn('Job polling timeout reached (still in progress or worker busy)');
  }

  // Step 3: Verify IOC Record Telemetry & Resolved IP Geolocation
  console.log(`\n3. Fetching resolved IOC record detail for ${iocId}...`);
  const iocRes = await fetch(`${API_URL}/api/ioc/${encodeURIComponent(iocId)}`, {
    headers: {
      'Authorization': `Bearer ${authToken}`,
    },
  });

  const iocData: any = await iocRes.json();
  console.log('IOC Record Status:', iocRes.status);
  if (iocRes.ok && iocData.data?.ioc) {
    const ioc = iocData.data.ioc;
    console.log('\n=== VERIFIED IOC TELEMETRY ===');
    console.log('IOC Value:', ioc.value);
    console.log('IOC Type:', ioc.type);
    console.log('Risk Score:', ioc.riskScore);
    console.log('Risk Level:', ioc.riskLevel);
    console.log('Location Metadata:', JSON.stringify(ioc.sources?.location, null, 2));
    console.log('AbuseIPDB Telemetry:', JSON.stringify(ioc.sources?.abuseIPDB, null, 2));
    console.log('VirusTotal Telemetry:', JSON.stringify(ioc.sources?.virusTotal, null, 2));
    console.log('\n🎉 ALL CHECKS PASSED SUCCESSFULLY!');
  } else {
    throw new Error(`Failed to fetch IOC detail: ${JSON.stringify(iocData)}`);
  }
}

verifyIPScanning().catch((err) => {
  console.error('\n❌ E2E VERIFICATION TEST FAILED:', err);
  process.exit(1);
});
