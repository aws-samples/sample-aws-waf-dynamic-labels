#!/usr/bin/env node
import 'source-map-support/register';
import * as cdk from 'aws-cdk-lib';
import { AwsSolutionsChecks } from 'cdk-nag';
import { WafDemoStack } from '../lib/waf-demo-stack';

const app = new cdk.App();

new WafDemoStack(app, 'WafDynamicLabelsDemo', {
  env: {
    account: process.env.CDK_DEFAULT_ACCOUNT,
    region: 'us-east-1', // Required for CloudFront WAF
  },
  description: 'AWS WAF Dynamic Label Interpolation Demo (blog post companion)',
});

cdk.Aspects.of(app).add(new AwsSolutionsChecks({ verbose: true }));
