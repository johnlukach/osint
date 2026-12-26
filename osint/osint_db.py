from aws_cdk import (
    RemovalPolicy,
    Stack,
    aws_dynamodb as _dynamodb,
    aws_iam as _iam,
    aws_ssm as _ssm
)

from constructs import Construct

class OsintDb(Stack):

    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)

        _dynamodb.TableV2(
            self, 'source',
            table_name = 'source',
            partition_key = _dynamodb.Attribute(
                name = 'pk',
                type = _dynamodb.AttributeType.STRING
            ),
            sort_key = _dynamodb.Attribute(
                name = 'sk',
                type = _dynamodb.AttributeType.STRING
            ),
            billing = _dynamodb.Billing.on_demand(),
            point_in_time_recovery_specification = _dynamodb.PointInTimeRecoverySpecification(
                point_in_time_recovery_enabled = True
            ),
            removal_policy = RemovalPolicy.RETAIN
        )

        accounts = [
            _ssm.StringParameter.value_for_string_parameter(self, f'/account/{name}')
            for name in ('agent', 'beta', 'ioc')
        ]

        def tld_policy(region):
            return _iam.PolicyDocument(
                statements = [
                    _iam.PolicyStatement(
                        actions = ['dynamodb:GetItem', 'dynamodb:Query'],
                        principals = [_iam.AccountPrincipal(account) for account in accounts],
                        resources = [f'arn:{self.partition}:dynamodb:{region}:{self.account}:table/tld']
                    )
                ]
            )

        _dynamodb.TableV2(
            self, 'tld',
            table_name = 'tld',
            partition_key = _dynamodb.Attribute(name = 'pk', type = _dynamodb.AttributeType.STRING),
            sort_key = _dynamodb.Attribute(name = 'sk', type = _dynamodb.AttributeType.STRING),
            billing = _dynamodb.Billing.on_demand(),
            resource_policy = tld_policy(self.region),
            replicas = [
                _dynamodb.ReplicaTableProps(region = region, resource_policy = tld_policy(region))
                for region in ('us-east-1', 'us-west-2')
            ],
            removal_policy = RemovalPolicy.RETAIN
        )
