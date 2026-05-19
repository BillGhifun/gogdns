package webctlserver

import (
	"GOGDNS/database"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/labstack/echo/v4"
)

func clientGetLst(c echo.Context) error {
	// 调用之前定义的获取简要信息函数
	briefs := database.GetAllClientBriefs()
	return c.JSON(http.StatusOK, briefs)
}

func clientGetCfg(c echo.Context) error {
	// 获取 URL 中的 id 参数
	uuid := c.QueryParam("uuid")
	if uuid == "" {
		return c.JSON(http.StatusBadRequest, map[string]string{"error": "uuid 不能为空"})
	}
	// 直接从 sync.Map 获取数据
	val, err := database.GetFullConfigByUUID(uuid)
	if err != nil {
		return c.JSON(http.StatusNotFound, map[string]string{"error": "配置不存在"})
	}
	// 直接返回 JSON
	// 注意：Echo 的 c.JSON 会自动处理序列化，不需要手动转 string
	return c.String(http.StatusOK, val)
}

func clientCfgCreate(c echo.Context) error {
	// 从表单数据中获取参数
	mode := c.FormValue("mode")
	clientID := c.FormValue("client_id")
	configStr := c.FormValue("config")

	// 验证必需参数
	if mode != "create" {
		return c.JSON(http.StatusBadRequest, map[string]interface{}{
			"error": "mode参数必须为'create'",
		})
	}

	if clientID == "" {
		return c.JSON(http.StatusBadRequest, map[string]interface{}{
			"error": "client_id不能为空",
		})
	}

	if configStr == "" {
		return c.JSON(http.StatusBadRequest, map[string]interface{}{
			"error": "config参数不能为空",
		})
	}

	// 解析配置JSON字符串
	var clientConfig database.ClientConfig
	if err := json.Unmarshal([]byte(configStr), &clientConfig); err != nil {
		return c.JSON(http.StatusBadRequest, map[string]interface{}{
			"error": fmt.Sprintf("配置JSON解析失败: %s", err.Error()),
		})
	}

	// 验证配置数据
	if clientConfig.ClientID == "" {
		return c.JSON(http.StatusBadRequest, map[string]interface{}{
			"error": "配置中的客户端ID不能为空",
		})
	}

	// 检查ClientID是否重复
	for _, cfg := range database.ClientCfg {
		if cfg.ClientID == clientID {
			return c.JSON(http.StatusConflict, map[string]interface{}{
				"error": fmt.Sprintf("客户端ID %s 已存在", clientID),
			})
		}
	}

	// 创建数据库记录（UUID由数据库自动生成）
	clientCfgData := database.ClientCfgData{
		ClientID: clientID,
		ClientIP: "", // 可根据需要设置
		Describe: clientConfig.ClientDescribe,
		Config:   configStr, // 直接使用原始JSON字符串
		State:    1,         // 默认启用
	}

	// 插入到数据库（UUID会自动生成）
	if err := database.InsertClientCfg(clientCfgData); err != nil {
		return c.JSON(http.StatusInternalServerError, map[string]interface{}{
			"error": fmt.Sprintf("数据库插入失败: %s", err.Error()),
		})
	}

	database.InitClientCfg() // 重新加载数据库

	// 重新加载客户端配置
	//if err := database.LoadClientConfigs(); err != nil {
	//	system.DNSLog.Warning(fmt.Sprintf("重新加载客户端配置时出错: %s", err.Error()))
	//}

	// 设置正确的响应头
	c.Response().Header().Set("Content-Type", "application/json; charset=UTF-8")

	return c.JSON(http.StatusCreated, map[string]interface{}{
		"message":   "客户端配置创建成功",
		"client_id": clientID,
	})
}

func clientCfgDel(c echo.Context) error {
	// 从表单数据中获取参数
	uuid := c.FormValue("uuid")

	// 验证必需参数
	if uuid == "" {
		return c.JSON(http.StatusBadRequest, map[string]interface{}{
			"error": "uuid参数不能为空",
		})
	}

	// 根据UUID从内存中删除客户端配置
	var found bool
	var clientIDToDelete string
	database.ClientConfigs.Range(func(key, value interface{}) bool {
		if config, ok := value.(database.ClientConfig); ok {
			if config.UUID == uuid {
				clientIDToDelete = config.ClientID
				database.ClientConfigs.Delete(key)
				found = true
				return false // 找到后停止遍历
			}
		}
		return true
	})

	if !found {
		return c.JSON(http.StatusNotFound, map[string]interface{}{
			"error": fmt.Sprintf("未找到UUID为 %s 的客户端配置", uuid),
		})
	}

	// 从主数据数组中删除
	var targetIndex int
	var foundInArray bool
	for i, cfg := range database.ClientCfg {
		if cfg.UUID == uuid {
			targetIndex = i
			foundInArray = true
			break
		}
	}

	if foundInArray {
		// 从切片中移除元素
		database.ClientCfg = append(database.ClientCfg[:targetIndex], database.ClientCfg[targetIndex+1:]...)
	}

	// 从数据库中删除
	if err := database.DeleteClientCfg(uuid); err != nil {
		return c.JSON(http.StatusInternalServerError, map[string]interface{}{
			"error": fmt.Sprintf("数据库删除失败: %s", err.Error()),
		})
	}

	// 重新加载客户端配置
	database.InitClientCfg()

	// 设置正确的响应头
	c.Response().Header().Set("Content-Type", "application/json; charset=UTF-8")

	return c.JSON(http.StatusOK, map[string]interface{}{
		"message":   "客户端配置删除成功",
		"uuid":      uuid,
		"client_id": clientIDToDelete,
	})
}

func clientCfgEdit(c echo.Context) error {
	// 从表单数据中获取参数
	mode := c.FormValue("mode")
	uuid := c.FormValue("uuid")
	configStr := c.FormValue("config")

	// 验证必需参数
	if mode != "edit" {
		return c.JSON(http.StatusBadRequest, map[string]interface{}{
			"error": "mode参数必须为'edit'",
		})
	}

	if uuid == "" {
		return c.JSON(http.StatusBadRequest, map[string]interface{}{
			"error": "uuid参数不能为空",
		})
	}

	if configStr == "" {
		return c.JSON(http.StatusBadRequest, map[string]interface{}{
			"error": "config参数不能为空",
		})
	}

	// 解析配置JSON字符串
	var clientConfig database.ClientConfig
	if err := json.Unmarshal([]byte(configStr), &clientConfig); err != nil {
		return c.JSON(http.StatusBadRequest, map[string]interface{}{
			"error": fmt.Sprintf("配置JSON解析失败: %s", err.Error()),
		})
	}

	// 验证配置数据
	if clientConfig.ClientID == "" {
		return c.JSON(http.StatusBadRequest, map[string]interface{}{
			"error": "配置中的客户端ID不能为空",
		})
	}

	// 根据UUID更新数据库中的相应数据与ClientConfigs中的数据
	// 先寻找匹配ClientConfigs的UUID对应的条目,如果有匹配项则更新数据
	var found bool
	database.ClientConfigs.Range(func(key, value interface{}) bool {
		if config, ok := value.(database.ClientConfig); ok { // 更新全局客户端变量数据
			if config.UUID == uuid {
				// 直接替换配置
				database.ClientConfigs.Store(key, clientConfig)
				found = true
				return false // 找到后停止遍历
			}
		}
		return true
	})
	if !found {
		return c.JSON(http.StatusNotFound, map[string]interface{}{
			"error": fmt.Sprintf("未找到UUID为 %s 的客户端配置", uuid),
		})
	}

	var targetIndex int
	for i, cfg := range database.ClientCfg { // 更新主数据
		if cfg.UUID == uuid {
			targetIndex = i
			found = true
			break
		}
	}
	if !found {
		return c.JSON(http.StatusNotFound, map[string]interface{}{
			"error": fmt.Sprintf("未找到UUID为 %s 的客户端配置", uuid),
		})
	}

	// 更新database.ClientCfg中的相应数据
	database.ClientCfg[targetIndex].Config = configStr
	database.ClientCfg[targetIndex].Describe = clientConfig.ClientDescribe
	database.ClientCfg[targetIndex].State = 1 // 默认启用

	// 更新数据库
	clientCfgData := database.ClientCfgData{
		UUID:     uuid,
		ClientID: database.ClientCfg[targetIndex].ClientID,
		ClientIP: database.ClientCfg[targetIndex].ClientIP,
		Describe: database.ClientCfg[targetIndex].Describe,
		Config:   database.ClientCfg[targetIndex].Config,
		State:    database.ClientCfg[targetIndex].State,
	}
	if err := database.UpdateClientCfg(uuid, clientCfgData); err != nil {
		return c.JSON(http.StatusInternalServerError, map[string]interface{}{
			"error": fmt.Sprintf("更新数据库失败: %s", err.Error()),
		})
	}

	// 重新加载客户端配置
	database.InitClientCfg()

	// 设置正确的响应头
	c.Response().Header().Set("Content-Type", "application/json; charset=UTF-8")

	return c.JSON(http.StatusOK, map[string]interface{}{
		"message": "客户端配置更新成功",
		"uuid":    uuid,
	})
}
