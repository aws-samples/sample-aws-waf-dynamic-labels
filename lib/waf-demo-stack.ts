import * as cdk from 'aws-cdk-lib';
import * as cloudfront from 'aws-cdk-lib/aws-cloudfront';
import * as origins from 'aws-cdk-lib/aws-cloudfront-origins';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import { NodejsFunction } from 'aws-cdk-lib/aws-lambda-nodejs';
import * as wafv2 from 'aws-cdk-lib/aws-wafv2';
import { NagSuppressions } from 'cdk-nag';
import { Construct } from 'constructs';
import * as path from 'path';

export class WafDemoStack extends cdk.Stack {
  constructor(scope: Construct, id: string, props?: cdk.StackProps) {
    super(scope, id, props);

    // ========================================
    // Lambda Function with Function URL
    // ========================================
    const fn = new NodejsFunction(this, 'DemoFunction', {
      entry: path.join(__dirname, '../lambda/index.ts'),
      runtime: lambda.Runtime.NODEJS_LATEST,
      handler: 'handler',
    });

    const fnUrl = fn.addFunctionUrl({
      authType: lambda.FunctionUrlAuthType.AWS_IAM,
    });

    // ========================================
    // WAF WebACL (CLOUDFRONT scope)
    // ========================================
    const webAclName = 'waf-dynamic-labels-demo';

    const webAcl = new wafv2.CfnWebACL(this, 'WebACL', {
      name: webAclName,
      scope: 'CLOUDFRONT',
      defaultAction: { allow: {} },
      visibilityConfig: {
        sampledRequestsEnabled: true,
        cloudWatchMetricsEnabled: true,
        metricName: 'waf-demo-webacl',
      },
      customResponseBodies: {
        'block-page': {
          contentType: 'TEXT_HTML',
          content: `<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>Request Blocked</title>
<style>body{font-family:system-ui,sans-serif;max-width:600px;margin:80px auto;padding:0 20px;color:#333}
h1{color:#d32f2f}code{background:#f5f5f5;padding:2px 6px;border-radius:3px}
.info{background:#fff3e0;border-left:4px solid #ff9800;padding:12px 16px;margin:20px 0}</style></head>
<body>
<h1>Request Blocked</h1>
<p>Your request was blocked by AWS WAF.</p>
<div class="info">
<p><strong>Your IP:</strong> <code>${"${awswaf:ip:}"}</code></p>
<p><strong>Request ID:</strong> <code>${"${awswaf:request_id:}"}</code></p>
</div>
<p>If you believe this is an error, contact support with the <strong>Request ID</strong> above.</p>
</body></html>`,
        },
      },
      rules: [
        // ========================================
        // Priority 50: Challenge on Root Path
        // Generates WAF token for fingerprint use cases
        // ========================================
        {
          name: 'challenge-root',
          priority: 50,
          statement: {
            byteMatchStatement: {
              searchString: '/',
              fieldToMatch: { uriPath: {} },
              textTransformations: [{ priority: 0, type: 'NONE' }],
              positionalConstraint: 'EXACTLY',
            },
          },
          action: { challenge: {} },
          visibilityConfig: {
            sampledRequestsEnabled: true,
            cloudWatchMetricsEnabled: true,
            metricName: 'challenge-root',
          },
        },

        // ========================================
        // Priority 100: AWS Bot Control Managed Rule Group
        // Targeted inspection in count mode — generates labels
        // ========================================
        {
          name: 'bot-control',
          priority: 100,
          statement: {
            managedRuleGroupStatement: {
              vendorName: 'AWS',
              name: 'AWSManagedRulesBotControlRuleSet',
              version: 'Version_5.0',
              managedRuleGroupConfigs: [
                {
                  awsManagedRulesBotControlRuleSet: {
                    inspectionLevel: 'TARGETED',
                  },
                },
              ],
            },
          },
          overrideAction: { count: {} },
          visibilityConfig: {
            sampledRequestsEnabled: true,
            cloudWatchMetricsEnabled: true,
            metricName: 'bot-control',
          },
        },

        // ========================================
        // Priority 150: Custom Label — Classify Tier
        // Applies app:tier:enterprise label based on x-api-key header
        // ========================================
        {
          name: 'classify-tier',
          priority: 150,
          statement: {
            byteMatchStatement: {
              searchString: 'pk_enterprise_',
              fieldToMatch: { singleHeader: { name: 'x-api-key' } },
              positionalConstraint: 'STARTS_WITH',
              textTransformations: [{ priority: 0, type: 'NONE' }],
            },
          },
          ruleLabels: [{ name: 'app:tier:enterprise' }],
          action: { count: {}},
          visibilityConfig: {
            sampledRequestsEnabled: true,
            cloudWatchMetricsEnabled: true,
            metricName: 'classify-tier',
          },
        },

        // ========================================
        // Priority 160: Custom Label — Forward Tier
        // Interpolates ${app:tier:} into x-customer-tier header
        // ========================================
        {
          name: 'forward-tier',
          priority: 160,
          statement: {
            labelMatchStatement: {
              scope: 'NAMESPACE',
              key: 'app:tier:',
            },
          },
          action: {
            count: {
              customRequestHandling: {
                insertHeaders: [
                  {
                    name: 'x-customer-tier',
                    value: cdk.Fn.join('', ['${awswaf:', cdk.Aws.ACCOUNT_ID, `:webacl:${webAclName}:app:tier:}`]),
                  },
                ],
              },
            },
          },
          visibilityConfig: {
            sampledRequestsEnabled: true,
            cloudWatchMetricsEnabled: true,
            metricName: 'forward-tier',
          },
        },

        // ========================================
        // Priority 300: Block with Custom Response Page
        // Uses ${awswaf:ip:} and ${awswaf:request_id:} interpolation
        // ========================================


        {
          name: 'block-with-custom-page',
          priority: 300,
          statement: {
            byteMatchStatement: {
              searchString: '/block-page',
              fieldToMatch: { uriPath: {} },
              textTransformations: [{ priority: 0, type: 'NONE' }],
              positionalConstraint: 'STARTS_WITH',
            },
          },
          action: {
            block: {
              customResponse: {
                responseCode: 403,
                customResponseBodyKey: 'block-page',
              },
            },
          },
          visibilityConfig: {
            sampledRequestsEnabled: true,
            cloudWatchMetricsEnabled: true,
            metricName: 'block-with-custom-page',
          },
        },

        // ========================================
        // Priority 400: Verify Redirect
        // Uses ${awswaf:ip:} and ${awswaf:request_id:} in a 302 Location header
        // ========================================
        {
          name: 'verify-redirect',
          priority: 400,
          statement: {
            byteMatchStatement: {
              searchString: '/verify',
              fieldToMatch: { uriPath: {} },
              textTransformations: [{ priority: 0, type: 'NONE' }],
              positionalConstraint: 'STARTS_WITH',
            },
          },
          action: {
            block: {
              customResponse: {
                responseCode: 302,
                responseHeaders: [
                  {
                    name: 'location',
                    value: '/verify?ip=${awswaf:ip:}&rid=${awswaf:request_id:}',
                  },
                ],
              },
            },
          },
          visibilityConfig: {
            sampledRequestsEnabled: true,
            cloudWatchMetricsEnabled: true,
            metricName: 'verify-redirect',
          },
        },

        // ========================================
        // Priority 500: Application Signalling
        // Uses ${awswaf:managed:aws:bot-control:bot:category:} interpolation
        // ========================================
        {
          name: 'app-signalling',
          priority: 500,
          statement: {
            byteMatchStatement: {
              searchString: '/app-signalling',
              fieldToMatch: { uriPath: {} },
              textTransformations: [{ priority: 0, type: 'NONE' }],
              positionalConstraint: 'STARTS_WITH',
            },
          },
          action: {
            count: {
              customRequestHandling: {
                insertHeaders: [
                  // Single-value namespace — resolves to one value (e.g., "search_engine")
                  {
                    name: 'x-waf-bot-category',
                    value: '${awswaf:managed:aws:bot-control:bot:category:}',
                  },
                  // Single-value namespace — resolves to the bot name (e.g., "googlebot")
                  {
                    name: 'x-waf-bot-name',
                    value: '${awswaf:managed:aws:bot-control:bot:name:}',
                  },
                  // Multi-value namespace — resolves to comma-separated list
                  // (e.g., "non_browser_user_agent,automated_browser")
                  {
                    name: 'x-waf-bot-signals',
                    value: '${awswaf:managed:aws:bot-control:signal:}',
                  },
                  // Token-derived values — unique per device/session
                  {
                    name: 'x-waf-fingerprint',
                    value: '${awswaf:managed:token:fingerprint:}',
                  },
                  {
                    name: 'x-waf-token-id',
                    value: '${awswaf:managed:token:id:}',
                  },
                  // Synthetic label — client IP from request context
                  {
                    name: 'x-waf-client-ip',
                    value: '${awswaf:ip:}',
                  },
                ],
              },
            },
          },
          visibilityConfig: {
            sampledRequestsEnabled: true,
            cloudWatchMetricsEnabled: true,
            metricName: 'app-signalling',
          },
        },

        // ========================================
        // Priority 700: Cache Segmentation
        // Inserts bot category header for CloudFront cache key
        // ========================================
        {
          name: 'cache-segmentation',
          priority: 700,
          statement: {
            byteMatchStatement: {
              searchString: '/cache-segment',
              fieldToMatch: { uriPath: {} },
              textTransformations: [{ priority: 0, type: 'NONE' }],
              positionalConstraint: 'STARTS_WITH',
            },
          },
          action: {
            count: {
              customRequestHandling: {
                insertHeaders: [
                  {
                    name: 'x-waf-bot-category',
                    value: '${awswaf:managed:aws:bot-control:bot:category:}',
                  },
                ],
              },
            },
          },
          visibilityConfig: {
            sampledRequestsEnabled: true,
            cloudWatchMetricsEnabled: true,
            metricName: 'cache-segmentation',
          },
        },
      ],
    });

    // ========================================
    // CloudFront Distribution with OAC
    // ========================================

    // Custom cache policy for cache segmentation
    const cacheSegmentPolicy = new cloudfront.CachePolicy(this, 'CacheSegmentPolicy', {
      cachePolicyName: 'cache-segment-policy',
      comment: 'Cache policy that includes x-amzn-waf-x-waf-bot-category header',
      defaultTtl: cdk.Duration.seconds(300),
      minTtl: cdk.Duration.seconds(0),
      maxTtl: cdk.Duration.seconds(600),
      headerBehavior: cloudfront.CacheHeaderBehavior.allowList('x-amzn-waf-x-waf-bot-category'),
      queryStringBehavior: cloudfront.CacheQueryStringBehavior.all(),
      cookieBehavior: cloudfront.CacheCookieBehavior.all(),
    });

    // Native OAC support — handles OAC creation and Lambda invoke permission automatically
    const origin = origins.FunctionUrlOrigin.withOriginAccessControl(fnUrl);

    const distribution = new cloudfront.Distribution(this, 'Distribution', {
      defaultBehavior: {
        origin,
        cachePolicy: cloudfront.CachePolicy.CACHING_DISABLED,
        originRequestPolicy: cloudfront.OriginRequestPolicy.ALL_VIEWER_EXCEPT_HOST_HEADER,
        viewerProtocolPolicy: cloudfront.ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
      },
      additionalBehaviors: {
        '/cache-segment*': {
          origin,
          cachePolicy: cacheSegmentPolicy,
          originRequestPolicy: cloudfront.OriginRequestPolicy.ALL_VIEWER_EXCEPT_HOST_HEADER,
          viewerProtocolPolicy: cloudfront.ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
        },
      },
      webAclId: webAcl.attrArn,
    });

    // ========================================
    // Outputs
    // ========================================
    new cdk.CfnOutput(this, 'DistributionUrl', {
      value: `https://${distribution.distributionDomainName}`,
      description: 'CloudFront distribution URL',
    });

    new cdk.CfnOutput(this, 'WebAclArn', {
      value: webAcl.attrArn,
      description: 'WAF WebACL ARN',
    });

    // ========================================
    // cdk-nag suppressions
    // ========================================
    NagSuppressions.addResourceSuppressions(distribution, [
      { id: 'AwsSolutions-CFR1', reason: 'Demo distribution — geo restrictions not required' },
      { id: 'AwsSolutions-CFR3', reason: 'Demo distribution — access logging not required' },
      { id: 'AwsSolutions-CFR4', reason: 'Demo distribution — using default CloudFront viewer certificate' },
    ]);

    NagSuppressions.addResourceSuppressions(fn, [
      {
        id: 'AwsSolutions-IAM4',
        reason: 'Lambda basic execution role is acceptable for a demo function',
        appliesTo: ['Policy::arn:<AWS::Partition>:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole'],
      },
      {
        id: 'AwsSolutions-L1',
        reason: 'Using NODEJS_LATEST which always resolves to the latest runtime',
      },
    ], true);
  }
}
