python -m venv venv
.\venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e .
Write-Host ""
Write-Host "ART V7 instalado. Rode:"
Write-Host ".\venv\Scripts\Activate.ps1"
Write-Host "art init"
