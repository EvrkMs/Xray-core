set -euo pipefail
export CGO_ENABLED=0 GOMAXPROCS=4 XRAY_LOCATION_ASSET="$LAB/assets"
root=$PWD
while read -r name owner sha;do
 cd "$LAB/$name"
 f=common/geodata/domain_matcher.go
 if [[ "$name" != pr7657 ]];then
 sed -i 's/switch runtime.GOOS {/switch platform := runtime.GOOS; mobileAudit(platform) {/' "$f"
 grep -q 'mobileAudit(platform)' "$f"
 echo 'package geodata; func mobileAudit(string) string {return "ios"}' > common/geodata/mobile_audit.go
 fi
 cp "$root/audit_test.go" common/geodata/audit_test.go
 go test -c ./common/geodata -o "$LAB/bin/$name"
done < "$root/versions.txt"
cd "$LAB"
for scene in ru ads zap dup attrs mixed;do
 MODE=prepare SCENE=$scene bin/main -test.run '^TestAudit$'
done
