set -euo pipefail
root=$PWD
export CGO_ENABLED=0 GOMAXPROCS=4
mkdir -p "$LAB"/{assets,bin,results}
cd "$LAB"
go version
go install golang.org/x/perf/cmd/benchstat@v0.0.0-20261209194708-331cfee220ce
download(){
 if [[ ! -s assets/$1 ]];then curl --retry 3 -fsSL "https://github.com/$2/releases/download/$3/$4" -o "assets/$1";fi
}
download loyalsoldier-geosite.dat Loyalsoldier/v2ray-rules-dat 202612132204 geosite.dat
download runetfreedom-geosite.dat runetfreedom/russia-v2ray-rules-dat 202612140115 geosite.dat
download runetfreedom-geoip.dat runetfreedom/russia-v2ray-rules-dat 202612140115 geoip.dat
download zapret.dat kutovoys/ru_gov_zapret 20261214125907 zapret.dat
(cd assets; sha256sum -c "$root/assets.sha256")
while read -r name owner sha;do
 mkdir -p "$name/resources"
 if [[ -f $name.tar ]];then tar xf "$name.tar" -C "$name";else
 curl --retry 3 -fsSL "https://codeload.github.com/$owner/Xray-core/tar.gz/$sha" | tar xz --strip-components=1 -C "$name"
 fi
 cd "$name"
 ln -sf "$LAB/assets/loyalsoldier-geosite.dat" resources/geosite.dat
 ln -sf "$LAB/assets/runetfreedom-geoip.dat" resources/geoip.dat
 go test ./common/geodata/... -count=1 | tee "$LAB/results/$name-tests.log"
 cd "$LAB"
done < "$root/versions.txt"
