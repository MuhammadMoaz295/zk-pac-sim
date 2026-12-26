$ErrorActionPreference = "Stop"

$BuildDir = "circuits/build"
$SnarkJs = "node_modules/snarkjs/build/cli.cjs"

New-Item -ItemType Directory -Force -Path $BuildDir | Out-Null

Write-Host "[1/5] Compiling policy_check.circom to R1CS + WASM..."
circom circuits/policy_check.circom --r1cs --wasm --sym -o $BuildDir -l node_modules

Write-Host "[2/5] Running local Powers of Tau (2^12 constraints, bn128)..."
node $SnarkJs powersoftau new bn128 12 "$BuildDir/pot12_0000.ptau"
node $SnarkJs powersoftau contribute "$BuildDir/pot12_0000.ptau" "$BuildDir/pot12_0001.ptau" --name="zk-pac-dev" -e="zk-pac-local-entropy-1"
node $SnarkJs powersoftau prepare phase2 "$BuildDir/pot12_0001.ptau" "$BuildDir/pot12_final.ptau"

Write-Host "[3/5] Running Groth16 circuit-specific setup..."
node $SnarkJs groth16 setup "$BuildDir/policy_check.r1cs" "$BuildDir/pot12_final.ptau" "$BuildDir/policy_0000.zkey"
node $SnarkJs zkey contribute "$BuildDir/policy_0000.zkey" "$BuildDir/policy_final.zkey" --name="zk-pac-phase2" -e="zk-pac-local-entropy-2"

Write-Host "[4/5] Exporting verification_key.json..."
node $SnarkJs zkey export verificationkey "$BuildDir/policy_final.zkey" "$BuildDir/verification_key.json"

Write-Host "[5/5] Done! Artifacts saved in $BuildDir"