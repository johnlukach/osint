import os
import unittest

os.environ.setdefault('JSII_RUNTIME_PACKAGE_CACHE_ROOT', os.path.expanduser('~/.jsii-package-cache'))

import aws_cdk as cdk
from aws_cdk.assertions import Match, Template

from osint.osint_stack import OsintStack


class GitHubStackTests(unittest.TestCase):
    def test_runner_uses_connection_and_workflow_webhook(self):
        stack = OsintStack(
            cdk.App(), 'Test', env=cdk.Environment(account='123456789012', region='us-east-2')
        )
        template = Template.from_stack(stack)
        roles = template.find_resources('AWS::IAM::Role', {
            'Properties': {
                'AssumeRolePolicyDocument': {
                    'Statement': Match.array_with([Match.object_like({
                        'Principal': {'Service': 'codebuild.amazonaws.com'}
                    })])
                },
                'Policies': Match.array_with([Match.object_like({
                    'PolicyDocument': {
                        'Statement': Match.array_with([Match.object_like({
                            'Action': [
                                'codeconnections:GetConnection',
                                'codeconnections:GetConnectionToken',
                                'codeconnections:UseConnection'
                            ],
                            'Resource': {'Ref': 'GitHubConnectionArn'}
                        })])
                    }
                })])
            }
        })
        self.assertEqual(len(roles), 1)
        role = next(iter(roles))
        template.has_resource_properties('AWS::CodeBuild::Project', {
            'Name': 'osint',
            'ServiceRole': {'Fn::GetAtt': [role, 'Arn']},
            'Source': Match.object_like({
                'Type': 'GITHUB',
                'Location': 'https://github.com/johnlukach/osint.git',
                'Auth': {'Type': 'CODECONNECTIONS', 'Resource': {'Ref': 'GitHubConnectionArn'}}
            }),
            'Triggers': Match.object_like({
                'Webhook': True,
                'FilterGroups': [[{'Type': 'EVENT', 'Pattern': 'WORKFLOW_JOB_QUEUED'}]]
            }),
            'Environment': Match.object_like({'Image': 'aws/codebuild/standard:7.0'})
        })


if __name__ == '__main__':
    unittest.main()
