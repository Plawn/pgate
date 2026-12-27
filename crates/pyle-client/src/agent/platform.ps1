$ErrorActionPreference = 'Stop'
$params = [System.Security.Cryptography.CngKeyCreationParameters]::new()
$params.Provider = [System.Security.Cryptography.CngProvider]::new('Microsoft Platform Crypto Provider')
$params.ExportPolicy = [System.Security.Cryptography.CngExportPolicies]::None
$params.KeyUsage = [System.Security.Cryptography.CngKeyUsages]::Signing
$key = [System.Security.Cryptography.CngKey]::Create([System.Security.Cryptography.CngAlgorithm]::ECDsaP256, $null, $params)
try {
    if (!$key.IsEphemeral -or $key.ExportPolicy -ne 0 -or $key.Provider.Provider -ne $params.Provider.Provider) { throw 'Unexpected provider or key policy' }
    $signer = [System.Security.Cryptography.ECDsaCng]::new($key)
    $blob = $key.Export([System.Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)
    if ($blob.Length -ne 72) { throw 'Expected P-256' }
    [Console]::WriteLine([Convert]::ToBase64String($blob, 8, 64))
    while ($null -ne ($line = [Console]::ReadLine())) {
        $hash = [Convert]::FromBase64String($line)
        if ($hash.Length -ne 32) { throw 'Expected SHA-256' }
        [Console]::WriteLine([Convert]::ToBase64String($signer.SignHash($hash)))
    }
} finally {
    if ($signer) { $signer.Dispose() }
    $key.Dispose()
}
