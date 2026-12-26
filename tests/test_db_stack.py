import os
import unittest

os.environ.setdefault('JSII_RUNTIME_PACKAGE_CACHE_ROOT', os.path.expanduser('~/.jsii-package-cache'))

import aws_cdk as cdk
from aws_cdk.assertions import Template

from osint.osint_db import OsintDb


class DbStackTests(unittest.TestCase):
    def test_tld_replicas_have_cross_account_read_policies(self):
        stack = OsintDb(
            cdk.App(), 'Test', env=cdk.Environment(account='123456789012', region='us-east-2')
        )
        template = Template.from_stack(stack).to_json()
        table = next(
            resource for resource in template['Resources'].values()
            if resource['Type'] == 'AWS::DynamoDB::GlobalTable'
            and resource['Properties']['TableName'] == 'tld'
        )
        parameters = template['Parameters']
        account_parameters = {
            key for key, value in parameters.items()
            if value.get('Default') in ('/account/agent', '/account/beta', '/account/ioc')
        }
        self.assertEqual(len(account_parameters), 3)
        replicas = {replica['Region']: replica for replica in table['Properties']['Replicas']}
        self.assertEqual(set(replicas), {'us-east-1', 'us-east-2', 'us-west-2'})
        for region, replica in replicas.items():
            with self.subTest(region=region):
                statement = replica['ResourcePolicy']['PolicyDocument']['Statement'][0]
                self.assertEqual(statement['Effect'], 'Allow')
                self.assertEqual(set(statement['Action']), {'dynamodb:GetItem', 'dynamodb:Query'})
                self.assertEqual(statement['Resource'], {
                    'Fn::Join': ['', [
                        'arn:', {'Ref': 'AWS::Partition'},
                        f':dynamodb:{region}:123456789012:table/tld'
                    ]]
                })
                self.assertCountEqual(statement['Principal']['AWS'], [
                    {'Fn::Join': ['', [
                        'arn:', {'Ref': 'AWS::Partition'},
                        ':iam::', {'Ref': account}, ':root'
                    ]]}
                    for account in account_parameters
                ])


if __name__ == '__main__':
    unittest.main()
