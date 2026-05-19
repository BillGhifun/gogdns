@echo off
setlocal enabledelayedexpansion

:: 切换到脚本所在目录
cd /d "%~dp0"

:: --- 新增：最先执行版本设置脚本 ---
echo [+] Pre-build: Setting version information...
if exist "system\setversion.cmd" (
    pushd system
    call setversion.cmd
    popd
    echo [Success] Version set completed.
) else (
    echo [Warning] system\setversion.cmd not found, skipping version set.
)
echo.

:: --- 1. 核心路径配置 ---
set "MY_GOROOT=E:\GOROOT\go1.26.2"
set "GO_BIN_PATH=%MY_GOROOT%\bin"

:: 注入环境变量
set "GOROOT=%MY_GOROOT%"
:: 将 Go 路径和可能的 GOPATH/bin 加入 PATH，确保能找到 go 和 go-bindata-assetfs
set "PATH=%GO_BIN_PATH%;%GOPATH%\bin;%PATH%"

:: --- 2. 项目配置 ---
set BIN_NAME=gogdns
set BUILD_ARGS=-buildvcs=false -tags nobypass -ldflags="-w -s" -trimpath
set OUT_DIR=./bin/nobypass

:: 基础环境检查
if not exist "%GO_BIN_PATH%\go.exe" (
    echo [Error] 在 %GO_BIN_PATH% 找不到 go.exe，请检查路径配置！
    pause & exit /b
)

:: --- 3. 静态资源打包 ---
echo [+] Step 1: Generating asset files...

:: 打包 www 目录
if exist "www\" (
    echo [Asset] Packaging www/ -^> websource/websource.go
    go-bindata-assetfs -o websource/websource.go -pkg=websource www/...
) else (
    echo [Warning] Directory 'www/' not found, skipping...
)

:: 打包 packages 目录
if exist "packages\" (
    echo [Asset] Packaging packages/ -^> releasefile/release_config.go -prefix="packages/"
    go-bindata-assetfs -o releasefile/release_config.go -pkg=releasefile -prefix="packages/" packages/...
) else (
    echo [Warning] Directory 'packages/' not found, skipping...
)

:: 检查资源生成是否报错
if %ERRORLEVEL% NEQ 0 (
    echo [Error] Asset generation failed. Please check if 'go-bindata-assetfs' is installed.
    pause & exit /b
)

:: --- 4. 编译准备 ---
echo.
echo [+] Step 2: Aligning go.mod version to 1.26.2...
go mod edit -go=1.26.2

echo [+] Running go mod tidy...
go mod tidy

if not exist "%OUT_DIR%" mkdir "%OUT_DIR%"

echo [+] GOROOT is set to: %GOROOT%
echo [+] Starting multi-platform build (WITHOUT BYPASS)...
echo.

:: --- 5. 编译任务列表 ---
:: 【修复3】使用 none 占位符替代空缺的扩展名，避免空参数解析异常
set TASKS="linux,arm,none" "linux,arm64,none" "linux,amd64,none" "linux,386,none" "windows,amd64,.exe" "windows,386,.exe"

:: 统一设置不依赖 C 环境
set CGO_ENABLED=0

for %%a in (%TASKS%) do (
    :: 解析时加上 "%%~a" 防止嵌套引号出错
    for /f "tokens=1,2,3 delims=," %%i in ("%%~a") do (
        set "GOOS=%%i"
        set "GOARCH=%%j"
        
        :: 处理后缀占位符
        if "%%k"=="none" (
            set "EXT="
        ) else (
            set "EXT=%%k"
        )
        
        :: 【修复1】使用 ^( 和 ^) 转义括号，防止提前闭合 for 循环块
        echo [Building] !GOOS!/!GOARCH! ^(nobypass^)...
        
        :: 【修复2】补全结尾缺失的 " 闭合引号
        go build %BUILD_ARGS% -o "%OUT_DIR%/%BIN_NAME%-!GOOS!-!GOARCH!_nobypass!EXT!"
        
        if !ERRORLEVEL! EQU 0 (
            echo [Success] Saved: %BIN_NAME%-!GOOS!-!GOARCH!_nobypass!EXT!
        ) else (
            echo [Error] Failed to build !GOOS!/!GOARCH!
        )
        echo.
    )
)

echo [+] All tasks completed successfully.
pause