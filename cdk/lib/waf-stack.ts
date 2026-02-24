import * as cdk from 'aws-cdk-lib';
import * as wafv2 from 'aws-cdk-lib/aws-wafv2';
import * as logs from 'aws-cdk-lib/aws-logs';
import * as secretsmanager from 'aws-cdk-lib/aws-secretsmanager';
import * as ssm from 'aws-cdk-lib/aws-ssm';
import { Construct } from 'constructs';

export interface WafStackProps extends cdk.StackProps {
  worldIdAppId: string;
  worldIdAction: string;
}

export class WafStack extends cdk.Stack {
  public readonly webAclArn: string;

  constructor(scope: Construct, id: string, props: WafStackProps) {
    super(scope, id, props);

    // Create WAF WebACL for CloudFront (must be in us-east-1)
    const webAcl = new wafv2.CfnWebACL(this, 'PcPartsCatalogWebAcl', {
      name: 'pc-parts-catalog-web-acl',
      scope: 'CLOUDFRONT',
      defaultAction: { allow: {} },
      visibilityConfig: {
        cloudWatchMetricsEnabled: true,
        metricName: 'PcPartsCatalogWebAcl',
        sampledRequestsEnabled: true,
      },
      rules: [
        {
          name: 'RateLimitRule',
          priority: 0,
          statement: {
            rateBasedStatement: {
              limit: 10,
              evaluationWindowSec: 60,
              aggregateKeyType: 'IP',
            },
          },
          action: {
            count: {
              customRequestHandling: {
                insertHeaders: [
                  {
                    name: 'bot-activity',
                    value: 'true',
                  },
                ],
              },
            },
          },
          visibilityConfig: {
            cloudWatchMetricsEnabled: true,
            metricName: 'RateLimitRule',
            sampledRequestsEnabled: true,
          },
        },
      ],
    });

    // Create CloudWatch Log Group for WAF logging (must be in same region as WAF)
    // Note: Log group name must start with 'aws-waf-logs-'
    const wafLogGroup = new logs.LogGroup(this, 'WafLogGroup', {
      logGroupName: 'aws-waf-logs-pc-parts-catalog',
      retention: logs.RetentionDays.ONE_MONTH,
      removalPolicy: cdk.RemovalPolicy.DESTROY,
    });

    // Configure WAF logging
    new wafv2.CfnLoggingConfiguration(this, 'WafLogging', {
      resourceArn: webAcl.attrArn,
      logDestinationConfigs: [wafLogGroup.logGroupArn],
    });

    // Session secret for HMAC-SHA256 cookie signing (auto-generated, never in CloudFormation template)
    new secretsmanager.Secret(this, 'SessionSecret', {
      secretName: 'proof-of-human/session-secret',
      generateSecretString: {
        excludePunctuation: true,
        passwordLength: 64,
      },
    });

    // SSM Parameters for non-secret World ID configuration
    new ssm.StringParameter(this, 'WorldIdAppIdParam', {
      parameterName: '/proof-of-human/worldid-app-id',
      stringValue: props.worldIdAppId,
      description: 'World ID App ID for verification',
    });

    new ssm.StringParameter(this, 'WorldIdActionParam', {
      parameterName: '/proof-of-human/worldid-action',
      stringValue: props.worldIdAction,
      description: 'World ID action identifier',
    });

    this.webAclArn = webAcl.attrArn;
  }
}
