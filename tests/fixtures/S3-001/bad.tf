resource "aws_s3_bucket_acl" "assets" {
  bucket = "acme-assets"
  acl    = "public-read"
}
