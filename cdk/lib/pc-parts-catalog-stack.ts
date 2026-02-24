import * as cdk from 'aws-cdk-lib';
import * as ec2 from 'aws-cdk-lib/aws-ec2';
import * as ecs from 'aws-cdk-lib/aws-ecs';
import * as ecs_patterns from 'aws-cdk-lib/aws-ecs-patterns';
import * as cloudfront from 'aws-cdk-lib/aws-cloudfront';
import * as origins from 'aws-cdk-lib/aws-cloudfront-origins';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import * as s3 from 'aws-cdk-lib/aws-s3';
import * as s3deploy from 'aws-cdk-lib/aws-s3-deployment';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as path from 'path';
import * as fs from 'fs';
import { Construct } from 'constructs';

export interface PcPartsCatalogStackProps extends cdk.StackProps {
  webAclArn: string;
  worldIdAppId: string;
  worldIdAction: string;
}

export class PcPartsCatalogStack extends cdk.Stack {
  constructor(scope: Construct, id: string, props: PcPartsCatalogStackProps) {
    super(scope, id, props);

    // Create VPC with public and private subnets
    const vpc = new ec2.Vpc(this, 'PcPartsCatalogVpc', {
      maxAzs: 2,
      natGateways: 1,
      subnetConfiguration: [
        {
          cidrMask: 24,
          name: 'Public',
          subnetType: ec2.SubnetType.PUBLIC,
        },
        {
          cidrMask: 24,
          name: 'Private',
          subnetType: ec2.SubnetType.PRIVATE_WITH_EGRESS,
        },
      ],
    });

    // Create ECS Cluster
    const cluster = new ecs.Cluster(this, 'PcPartsCatalogCluster', {
      vpc,
      clusterName: 'pc-parts-catalog-cluster',
    });

    // Create Fargate Service with ALB
    const fargateService = new ecs_patterns.ApplicationLoadBalancedFargateService(
      this,
      'PcPartsCatalogService',
      {
        cluster,
        cpu: 256,
        memoryLimitMiB: 512,
        desiredCount: 1,
        taskImageOptions: {
          image: ecs.ContainerImage.fromAsset(path.join(__dirname, '../../app'), {
            platform: cdk.aws_ecr_assets.Platform.LINUX_AMD64,
          }),
          containerPort: 3000,
          environment: {
            NODE_ENV: 'production',
          },
        },
        publicLoadBalancer: true,
        assignPublicIp: false,
      }
    );

    // Restrict ALB security group to CloudFront only (prefix list ID is region-specific)
    const cfPrefixList = ec2.PrefixList.fromLookup(this, 'CloudFrontPrefixList', {
      prefixListName: 'com.amazonaws.global.cloudfront.origin-facing',
    });
    const albSg = fargateService.loadBalancer.connections.securityGroups[0];
    albSg.addIngressRule(
      ec2.Peer.prefixList(cfPrefixList.prefixListId),
      ec2.Port.tcp(80),
      'Allow inbound HTTP from CloudFront only',
    );
    // Remove the default 0.0.0.0/0 rule by clearing and re-adding only CloudFront
    const cfnSg = albSg.node.defaultChild as ec2.CfnSecurityGroup;
    cfnSg.addPropertyOverride('SecurityGroupIngress', [
      {
        IpProtocol: 'tcp',
        FromPort: 80,
        ToPort: 80,
        SourcePrefixListId: cfPrefixList.prefixListId,
        Description: 'Allow inbound HTTP from CloudFront only',
      },
    ]);

    // Configure health check
    fargateService.targetGroup.configureHealthCheck({
      path: '/health',
      healthyHttpCodes: '200',
    });

    // Auto-scaling configuration
    const scaling = fargateService.service.autoScaleTaskCount({
      minCapacity: 1,
      maxCapacity: 4,
    });

    scaling.scaleOnCpuUtilization('CpuScaling', {
      targetUtilizationPercent: 70,
    });

    // S3 bucket for the challenge page (served via CloudFront)
    const challengeBucket = new s3.Bucket(this, 'ChallengeBucket', {
      removalPolicy: cdk.RemovalPolicy.DESTROY,
      autoDeleteObjects: true,
      blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL,
    });

    // Generate challenge HTML from template with World ID config baked in
    const challengeHtml = this.generateChallengeHtml(props.worldIdAppId, props.worldIdAction);

    // Create Lambda@Edge function for World ID verification challenge (Viewer Request)
    const challengeEdgeFunction = new cloudfront.experimental.EdgeFunction(this, 'WorldIdChallengeEdgeFunction', {
      runtime: lambda.Runtime.NODEJS_20_X,
      handler: 'index.handler',
      code: lambda.Code.fromAsset(path.join(__dirname, '../lambda/edge')),
      description: 'Lambda@Edge for World ID verification — redirects to challenge page',
    });

    // Create Lambda@Edge function for World ID verification API (Origin Request)
    const verifyEdgeFunction = new cloudfront.experimental.EdgeFunction(this, 'WorldIdVerifyEdgeFunction', {
      runtime: lambda.Runtime.NODEJS_20_X,
      handler: 'index.handler',
      code: lambda.Code.fromAsset(path.join(__dirname, '../lambda/verify-edge')),
      description: 'Lambda@Edge for World ID proof verification',
      timeout: cdk.Duration.seconds(30),
    });

    // Grant Lambda@Edge functions access to Secrets Manager (us-east-1) for session secret
    const secretsPolicy = new iam.PolicyStatement({
      actions: ['secretsmanager:GetSecretValue'],
      resources: [`arn:aws:secretsmanager:us-east-1:${this.account}:secret:proof-of-human/session-secret-*`],
    });
    challengeEdgeFunction.addToRolePolicy(secretsPolicy);
    verifyEdgeFunction.addToRolePolicy(secretsPolicy);

    // Grant verify Lambda access to SSM Parameter Store (us-east-1) for World ID config
    verifyEdgeFunction.addToRolePolicy(new iam.PolicyStatement({
      actions: ['ssm:GetParameters'],
      resources: [`arn:aws:ssm:us-east-1:${this.account}:parameter/proof-of-human/*`],
    }));

    // Security headers for the challenge page (S3-hosted, no app server to set headers)
    const challengeResponseHeadersPolicy = new cloudfront.ResponseHeadersPolicy(this, 'ChallengeSecurityHeaders', {
      responseHeadersPolicyName: 'ChallengePageSecurityHeaders',
      securityHeadersBehavior: {
        contentTypeOptions: { override: true },
        frameOptions: { frameOption: cloudfront.HeadersFrameOption.DENY, override: true },
        referrerPolicy: {
          referrerPolicy: cloudfront.HeadersReferrerPolicy.STRICT_ORIGIN_WHEN_CROSS_ORIGIN,
          override: true,
        },
        strictTransportSecurity: {
          accessControlMaxAge: cdk.Duration.seconds(63072000),
          includeSubdomains: true,
          override: true,
        },
        contentSecurityPolicy: {
          contentSecurityPolicy: "default-src 'none'; script-src 'unsafe-inline' https://unpkg.com; style-src 'unsafe-inline'; connect-src 'self' https://bridge.worldcoin.org wss://bridge.worldcoin.org; img-src data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
          override: true,
        },
      },
    });

    // Create CloudFront origins
    const albOrigin = new origins.LoadBalancerV2Origin(fargateService.loadBalancer, {
      protocolPolicy: cloudfront.OriginProtocolPolicy.HTTP_ONLY,
    });
    const challengeOrigin = origins.S3BucketOrigin.withOriginAccessControl(challengeBucket);

    // Create CloudFront distribution
    const distribution = new cloudfront.Distribution(this, 'PcPartsCatalogDistribution', {
      defaultBehavior: {
        origin: albOrigin,
        viewerProtocolPolicy: cloudfront.ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
        allowedMethods: cloudfront.AllowedMethods.ALLOW_ALL,
        cachePolicy: cloudfront.CachePolicy.CACHING_DISABLED,
        originRequestPolicy: cloudfront.OriginRequestPolicy.ALL_VIEWER,
        edgeLambdas: [
          {
            functionVersion: challengeEdgeFunction.currentVersion,
            eventType: cloudfront.LambdaEdgeEventType.VIEWER_REQUEST,
          },
        ],
      },
      additionalBehaviors: {
        '/worldid-verify': {
          origin: albOrigin,
          viewerProtocolPolicy: cloudfront.ViewerProtocolPolicy.HTTPS_ONLY,
          allowedMethods: cloudfront.AllowedMethods.ALLOW_ALL,
          cachePolicy: cloudfront.CachePolicy.CACHING_DISABLED,
          originRequestPolicy: cloudfront.OriginRequestPolicy.ALL_VIEWER,
          edgeLambdas: [
            {
              functionVersion: verifyEdgeFunction.currentVersion,
              eventType: cloudfront.LambdaEdgeEventType.ORIGIN_REQUEST,
              includeBody: true,
            },
          ],
        },
        '/challenge': {
          origin: challengeOrigin,
          viewerProtocolPolicy: cloudfront.ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
          allowedMethods: cloudfront.AllowedMethods.ALLOW_GET_HEAD,
          cachePolicy: cloudfront.CachePolicy.CACHING_OPTIMIZED,
          responseHeadersPolicy: challengeResponseHeadersPolicy,
        },
      },
      webAclId: props.webAclArn,
    });

    // Deploy challenge page to S3 (with CloudFront cache invalidation)
    new s3deploy.BucketDeployment(this, 'ChallengePageDeploy', {
      sources: [s3deploy.Source.data('challenge', challengeHtml)],
      destinationBucket: challengeBucket,
      contentType: 'text/html; charset=utf-8',
      distribution,
      distributionPaths: ['/challenge'],
    });

    // Output the CloudFront distribution domain name
    new cdk.CfnOutput(this, 'CloudFrontDomainName', {
      value: distribution.distributionDomainName,
      description: 'CloudFront Distribution Domain Name',
    });

    // Output the ALB DNS name
    new cdk.CfnOutput(this, 'LoadBalancerDNS', {
      value: fargateService.loadBalancer.loadBalancerDnsName,
      description: 'Application Load Balancer DNS Name',
    });

  }

  private generateChallengeHtml(appId: string, action: string): string {
    const templatePath = path.join(__dirname, '../static/challenge.html');
    const template = fs.readFileSync(templatePath, 'utf8');
    return template
      .replace('{{APP_ID_JSON}}', JSON.stringify(appId))
      .replace('{{ACTION_JSON}}', JSON.stringify(action));
  }
}
