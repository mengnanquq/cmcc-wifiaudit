#优先取传入的插件路径参数
if [  -n "$1" ];then
    path=$1
fi

#传入参数为空则根据当前路径取插件路径
if [ ! -n "$path" ];then 
    path=$(cd `dirname $0`;pwd)
fi

#最后取默认插件路径
if [ ! -n "$path" ];then
    path=/data/fhwifiaudit/bin
fi

#is_wifiaudit_start=0
#sleep 30
while true; do
if [ ! -f ${path}/../etc/fhconf.cfg ] ||  [[ `cat ${path}/../etc/fhconf.cfg |wc -l` -le 80 ]]; then
    echo  "no fhconf.cfg file" 
    cp ${path}/../etc/fhconf_bak ${path}/../etc/fhconf.cfg -rf
    cd ${path}/
    killall fhcontrol
else
    if [ ! -n "$is_wifiaudit_start" ]; then
	cp ${path}/../etc/fhconf.cfg ${path}/../etc/fhconf_bak -rf
        echo  "copy bak fhconf.cfg file"
    fi
fi

if [ ! -f ${path}/../etc/basicinfo ] || [[ `cat ${path}/../etc/basicinfo |wc -l` -le 10 ]] ; then
    echo  "no basicinfo file" 
    cp ${path}/../etc/basicinfo_bak ${path}/../etc/basicinfo -rf
    cd ${path}
    killall fhcontrol
else
    if [ ! -n "$is_wifiaudit_start" ];then
	cp ${path}/../etc/basicinfo ${path}/../etc/basicinfo_bak -rf
        echo  "copy bak basicinfo file"
	fi
fi

if [ ! -f ${path}/../etc/fhwifiauth.conf ] || [[ `cat ${path}/../etc/fhwifiauth.conf |wc -l` -le 50 ]]; then
    echo  "no fhwifiauth.conf file" 
    cp ${path}/../etc/fhwifiauth_bak ${path}/../etc/fhwifiauth.conf -rf
    cd ${path}
    killall fhwifiauth
else
    if [ ! -n "$is_wifiaudit_start" ];then
	cp ${path}/../etc/fhwifiauth.conf ${path}/../etc/fhwifiauth_bak -rf
        echo  "copy bak fhwifiauth.conf file"
	fi
fi


if [ ! "`ps | grep fhcontrol | grep -v grep`" ]; then
       ${path}/fhcontrol &
fi

if [ ! "`ps | grep fhwifiauth | grep -v grep`" ]; then
       ${path}/fhwifiauth &
fi

if [ ! "`ps | grep pacinspection | grep -v grep`" ]; then
       ${path}/pacinspection &
fi 
#if [ ! -n $is_wifiaudit_start];then
 is_wifiaudit_start=yes
#fi

 sleep 30

 done
