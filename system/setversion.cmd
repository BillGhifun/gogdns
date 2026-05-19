@echo off
setlocal enabledelayedexpansion

:: 获取日期（yyyyMMdd）
for /f "tokens=1-3 delims=/- " %%a in ('date /t') do (
    set "year=%%a"
    set "month=%%b"
    set "day=%%c"
)
:: 补零（防止单数位）
set "month=0%month%" & set "month=%month:~-2%"
set "day=0%day%" & set "day=%day:~-2%"
set "datepart=%year%%month%%day%"

:: 获取时间（HHmmss），处理前导空格问题
for /f "tokens=1-3 delims=:." %%a in ("%time%") do (
    set "hour=%%a"
    set "min=%%b"
    set "sec=%%c"
)

:: 去除所有字段的空格（防止 " 1: 7: 5" 导致问题）
set "hour=%hour: =%"
set "min=%min: =%"
set "sec=%sec: =%"

:: 补零（仅当长度为1时才补零）
if "!hour:~1!"=="" set "hour=0%hour%"
if "!min:~1!"=="" set "min=0%min%"
if "!sec:~1!"=="" set "sec=0%sec%"
set "timepart=%hour%%min%%sec%"

:: 组合成 yyyyMMdd-HHmmss
set "timestamp=%datepart%-%timepart%"

:: 替换 setversion.txt 中的 %VERSION% 并写入 setversion.go
(for /f "delims=" %%l in (setversion.txt) do (
    set "line=%%l"
    set "line=!line:%%VERSION%%=%timestamp%!"
    echo !line!
)) > setversion.go

endlocal