"""Least-privilege access for a backup destination, per provider (shown on the Destinations form and in
UPGRADE-v9.3-backup.md). Written from the providers' IAM references; not applied to a real account by
RADIS - check them in your account before relying on them."""
from __future__ import annotations

import json
from typing import Optional


def policy(provider: str, bucket: str, prefix: Optional[str] = None, sse: Optional[str] = None,
           kms_key_id: Optional[str] = None, account: Optional[str] = None) -> dict:
    """{format: json|text, text, notes[]} for the destination."""
    b = bucket or "<bucket>"
    pre = (prefix or "").strip("/")
    if provider in ("s3", "s3compat"):
        obj = f"arn:aws:s3:::{b}/{pre + '/' if pre else ''}*"
        st = [{"Sid": "GuardLynxBackupList", "Effect": "Allow", "Action": ["s3:ListBucket"], "Resource": f"arn:aws:s3:::{b}"},
              {"Sid": "GuardLynxBackupObjects", "Effect": "Allow",
               "Action": ["s3:PutObject", "s3:GetObject", "s3:DeleteObject", "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts"],
               "Resource": obj}]
        if pre:
            st[0]["Condition"] = {"StringLike": {"s3:prefix": [f"{pre}/*", f"{pre}/"]}}
        if sse == "aws:kms":
            st.append({"Sid": "GuardLynxBackupKms", "Effect": "Allow", "Action": ["kms:GenerateDataKey", "kms:Decrypt"],
                       "Resource": kms_key_id or "<kms key arn>"})
        notes = ["Attach to a dedicated IAM user whose access key you enter here. Presigned URLs act with this user's rights, "
                 "for at most the URL lifetime."]
        if provider == "s3compat":
            notes = ["MinIO and Wasabi accept this IAM-style policy for the access key's user. Linode Object Storage: create a "
                     "limited access key with Read/Write on this bucket only (Linode Cloud Manager -> Object Storage -> Access Keys)."]
        return {"format": "json", "text": json.dumps({"Version": "2012-10-17", "Statement": st}, indent=2), "notes": notes}
    if provider == "gcs":
        text = "\n".join([
            "# Google Cloud SDK (Linux - bash, or Windows - PowerShell with gcloud):",
            f"gcloud storage buckets add-iam-policy-binding gs://{b} --member=serviceAccount:{account or '<service account e-mail>'} --role=roles/storage.objectUser",
            "# or a custom role on the bucket with: storage.objects.create, storage.objects.get, storage.objects.delete,",
            "#   storage.objects.list, storage.multipartUploads.create, storage.multipartUploads.abort, storage.multipartUploads.listParts"])
        notes = ["Grant the role on the bucket, not the project. Signed URLs are made locally with the service account key "
                 "(no extra permission needed for signing)."]
        if sse == "kms":
            notes.append("CMEK: the Cloud Storage service agent of the project needs roles/cloudkms.cryptoKeyEncrypterDecrypter on the key.")
        return {"format": "text", "text": text, "notes": notes}
    if provider == "azure":
        return {"format": "text", "text": f"Storage account {account or '<account>'} -> Security + networking -> Access keys -> key1 (or key2)\n"
                                          f"Container: {b}",
                "notes": ["A storage account key grants full access to the whole storage account and cannot be narrowed: use a storage "
                          "account dedicated to backups. RADIS only hands out SAS limited to one blob (create/write, read or "
                          "delete) for minutes; Entra ID user-delegation SAS is not supported in 9.3."]}
    if provider == "oci":
        c = "<compartment>"
        text = "\n".join([
            f"Allow group GuardLynxBackup to read buckets in compartment {c} where target.bucket.name = '{b}'",
            f"Allow group GuardLynxBackup to manage objects in compartment {c} where target.bucket.name = '{b}'",
            f"Allow group GuardLynxBackup to manage buckets in compartment {c} where all {{target.bucket.name = '{b}', request.permission = 'PAR_MANAGE'}}",
            "Allow group GuardLynxBackup to read objectstorage-namespaces in tenancy   # only when the namespace field is left blank"])
        notes = ["The user of the API key is in group GuardLynxBackup. PARs are created per object, expire after the upload "
                 "and are deleted by RADIS right after it."]
        if sse == "kms":
            notes.append("Vault key: allow the Object Storage service of the region to use the key "
                         "(Allow service objectstorage-<region> to use keys in compartment <c>).")
        return {"format": "text", "text": text, "notes": notes}
    return {"format": "text", "text": "", "notes": []}
