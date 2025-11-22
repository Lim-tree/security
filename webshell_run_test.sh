#!/bin/bash

# YARA 규칙 파일 경로
rule_path="yara_test/webshell.yar"
scan_dir="yara_test/uploads"

#규칙 파일 존재 확인
if [ ! -f "$rule_path" ];then
	echo "Eroor : YARA rule 파일 찾기 실패 : $rule_file"
	exit 1
fi

#디렉토리 확인
if [ ! -d "$scan_dir" ];then
	echo "Eroor : SCAN 폴더 찾기 실패 : $scan_dir"
	exit 1
fi

#스캔 대상 디렉토리 내 룰 충족 여부 확인
find "$scan_dir" -type f | while read -r file; do
	result=$(yara "$rule_path" "$file" 2>&1)
	exit_code=$?

	if [ $exit_code -eq 0 ]; then
		if [ -n "result" ]; then
			echo "[DETECTED] $file --> $result"
		fi
	else
		echo "[ERROR] scanning $file"
		echo "-----$result-----"
	fi
done
