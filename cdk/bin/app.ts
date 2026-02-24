#!/usr/bin/env node
import 'source-map-support/register';
import * as cdk from 'aws-cdk-lib';
import * as fs from 'fs';
import * as path from 'path';
import { WafStack } from '../lib/waf-stack';
import { PcPartsCatalogStack } from '../lib/pc-parts-catalog-stack';

const app = new cdk.App();

const account = process.env.CDK_DEFAULT_ACCOUNT;
const region = process.env.CDK_DEFAULT_REGION || 'us-east-1';

// Read World ID configuration from config.json
let config: { worldid_app_id?: string; worldid_action?: string } = {};
try {
  config = JSON.parse(fs.readFileSync(path.join(__dirname, '../lambda/config.json'), 'utf8'));
} catch (e) {
  console.warn('config.json not found — SSM parameters will use placeholder values');
}

const worldIdAppId = config.worldid_app_id || 'app_REPLACE_WITH_YOUR_APP_ID';
const worldIdAction = config.worldid_action || 'suspiciousrequest';

// WAF WebACL + Secrets Manager + SSM Parameters (must be in us-east-1)
const wafStack = new WafStack(app, 'PcPartsCatalogWafStack', {
  env: { account, region: 'us-east-1' },
  crossRegionReferences: true,
  worldIdAppId,
  worldIdAction,
});

// Application stack deploys in the user's default region
const catalogStack = new PcPartsCatalogStack(app, 'PcPartsCatalogStack', {
  env: { account, region },
  crossRegionReferences: true,
  webAclArn: wafStack.webAclArn,
  worldIdAppId,
  worldIdAction,
});

catalogStack.addDependency(wafStack);
