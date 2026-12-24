import os
import unittest

os.environ.setdefault('JSII_RUNTIME_PACKAGE_CACHE_ROOT', os.path.expanduser('~/.jsii-package-cache'))

import aws_cdk as cdk
from aws_cdk.assertions import Template

from osint.osint_s3 import OsintS3


class S3StackTests(unittest.TestCase):
    def test_feed_buckets_expire_after_two_days(self):
        app = cdk.App()
        stack = OsintS3(app, 'Test', env=cdk.Environment(account='123456789012', region='us-east-2'))
        buckets = Template.from_stack(stack).find_resources('AWS::S3::Bucket')
        properties = {bucket['Properties']['BucketName']: bucket['Properties'] for bucket in buckets.values()}

        for name in ('addresses', 'domains'):
            with self.subTest(name=name):
                bucket = properties[f'osint-{name}-us-east-2-123456789012']
                self.assertEqual(bucket['LifecycleConfiguration']['Rules'], [{'ExpirationInDays': 2, 'Status': 'Enabled'}])
        self.assertNotIn('LifecycleConfiguration', properties['osint-built-us-east-2-123456789012'])


if __name__ == '__main__':
    unittest.main()
