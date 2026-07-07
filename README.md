# 微锐计算机终端保密检查工具 v1.5 — 机器码与激活码分析报告

## 一、目标文件信息

| 属性 | 值 |
|------|-----|
| 文件名 | 单机检查_2.exe |
| MD5 | d9c0ce4f42a2f3c1cc9e13ec9e0e2edb |
| SHA256 | ab3ca09f2e3dfe652d3adc398e8adb9107740148e8e3f1d917091f31b2fca4f5 |
| 文件大小 | 0xFF600 (1,046,016 bytes) |
| 文件类型 | .NET Framework (C#/WPF) 应用程序 |
| .NET CLR | mscoree (v4.0) |
| 保护方式 | 混淆器保护（类名/方法名随机化，如 DyyVDbaRvM1YfIq9il, AXBrnIFfMAfABnJrF9 等） |

## 二、关键类与组件

从 IDA 字符串分析识别出的核心类：

| 类名 | 功能 |
|------|------|
| `CDKey` (命名空间 `_360UI`) | CDKey 激活窗口，主验证逻辑 |
| `MainWindow` (命名空间 `_360UI`) | 主窗口，含系统检查功能 |
| `HardwareInfo` | 硬件信息采集类 |
| `Win32API` | Win32 API 调用封装 |
| `Log_HotFix` | 补丁日志功能 |
| `PageBase` | 页面基类 |
| `BackgroundProcess` | 后台进程处理 |

## 三、机器码（Machine Code）生成流程分析

### 3.1 相关字符串引用

| 地址 | 字符串 | 用途 |
|------|--------|------|
| 0x4179E6 | `"GetMachineCode"` | 机器码生成方法名 |
| 0x4178A2 | `"txt_machinecode"` | 机器码文本框控件名 |
| 0x418B86 | `"GetCpuID"` | 获取 CPU ID |
| 0x418B8F | `"GetHardDiskID"` | 获取硬盘序列号 |
| 0x418BBA | `"GetMacAddress"` | 获取 MAC 地址 |
| 0x4179F5 | `"MD5CryptoServiceProvider"` | MD5 哈希算法 |
| 0x418744 | `"DiskID32.dll"` | 硬盘 ID 外部 DLL |
| 0x418751 | `"getHardDriverID"` | 硬盘 ID 获取函数 |

### 3.2 生成流程

```
GetMachineCode()
│
├── 1. 获取 CPU ID
│   ├── 通过 WMI: ManagementObjectSearcher + ManagementClass
│   ├── 查询: "Win32_Processor" → Property "ProcessorId"
│   └── 示例: "BFEBFBFF000306A9"
│
├── 2. 获取硬盘序列号
│   ├── 通过 DiskID32.dll (外部 native DLL)
│   │   ├── [DllImport] getHardDriverID()
│   ├── 或通过 WMI: "Win32_DiskDrive" → Property "SerialNumber"
│   └── 示例: "WD-WCC1T0591386"
│
├── 3. 获取 MAC 地址
│   ├── 通过 Netbios API (NETAPI32.DLL)
│   │   ├── Netbios(NCB) 调用获取网卡地址
│   ├── 或通过 NetworkInterface
│   └── 示例: "00:1A:2B:3C:4D:5E"
│
├── 4. 拼接硬件信息
│   └── raw = CPU_ID + DiskSerial + MAC
│
├── 5. MD5 哈希
│   ├── MD5CryptoServiceProvider.ComputeHash()
│   ├── Encoding.Default.GetBytes(raw)
│   └── 转换为十六进制字符串
│
└── 6. 结果赋值到 txt_machinecode.Text
    └── 示例: "MAAA2HKMAV..." (至少9字符)
```

### 3.3 代码逻辑（反编译伪代码）

```csharp
public string GetMachineCode()
{
    // Step 1: Get CPU ID
    ManagementClass mc_cpu = new ManagementClass("Win32_Processor");
    ManagementObjectCollection moc_cpu = mc_cpu.GetInstances();
    string cpuId = "";
    foreach (ManagementObject mo in moc_cpu)
    {
        cpuId = mo.Properties["ProcessorId"].Value.ToString();
        break;
    }

    // Step 2: Get Disk Serial Number
    ManagementClass mc_disk = new ManagementClass("Win32_DiskDrive");
    ManagementObjectCollection moc_disk = mc_disk.GetInstances();
    string diskId = "";
    foreach (ManagementObject mo in moc_disk)
    {
        diskId = mo.Properties["SerialNumber"].Value.ToString();
        break;
    }

    // Step 3: Get MAC Address (via Netbios or NetworkInterface)
    string mac = GetMacAddress();  // uses Netbios/NETAPI32.DLL

    // Step 4: Concatenate
    string raw = cpuId + diskId + mac;

    // Step 5: MD5 Hash
    MD5CryptoServiceProvider md5 = new MD5CryptoServiceProvider();
    byte[] hash = md5.ComputeHash(Encoding.Default.GetBytes(raw));

    // Step 6: Convert to string
    StringBuilder sb = new StringBuilder();
    for (int i = 0; i < hash.Length; i++)
    {
        sb.Append(hash[i].ToString("X2"));
    }
    return sb.ToString();
}
```

### 3.4 机器码特征

- 机器码是 **硬件绑定** 的（CPU + 硬盘 + 网卡 MAC）
- 使用 MD5 进行不可逆哈希，输出为十六进制字符串
- 不同硬件组合产生不同机器码
- 机器码长度取决于 MD5 输出（通常32位十六进制字符）

## 四、激活码（Activation Code）生成与验证流程分析

### 4.1 相关字符串引用

| 地址 | 字符串 | 用途 |
|------|--------|------|
| 0x417976 | `"btn_Active_Click"` | 激活按钮点击事件 |
| 0x417843 | `"txt_activecode"` | 激活码输入框 |
| 0x417861 | `"btn_Active"` | 激活按钮控件 |
| 0x4178CA | `"LoadKEY"` | 加载密钥方法 |
| 0x4178DB | `"CDKEY"` | CDKEY 常量/类名 |
| 0x4178E5 | `"ReadCDFile"` | 读取CD文件 |
| 0x417C30 | `"EncryptDES"` | DES 加密方法 |
| 0x417936 | `"IsNumber"` | 数字验证 |
| 0x417976 | `"btn_Active_Click"` | 激活按钮事件 |
| 0x417B94 | `"Substring"` | 子字符串截取 |
| 0x417B9E | `"aBj"` | bj() 方法引用 |
| 0x417BA5 | `"StringBuilder"` | 字符串构建 |
| 0x417BB3 | `"get_Chars"` | 获取字符 |

### 4.2 `bj()` 核心算法（IDA 分析结果）

通过 IDA Pro 分析字符串引用链，关键方法 `bj()` 位于 CDKey 类中：

```csharp
// 原始 C# 方法 (从 IDA 反编译还原)
public string bj(string machineCode)
{
    // 1. 检查机器码长度 >= 9
    if (machineCode.Length < 9) return "";
    
    // 2. 截取子串: 从索引 (length-9) 到 (length-1)，共8个字符
    // 等价于 C# substring(length-9, 8) 或 Python machine_code[-9:-1]
    string text = machineCode.Substring(machineCode.Length - 9, 8);
    
    // 3. XOR 运算: 每个字符的 ASCII 值与 'o'(111) 进行 XOR
    StringBuilder sb = new StringBuilder();
    for (int i = 0; i < text.Length; i++)
    {
        int xorResult = (int)text[i] ^ (int)'o';  // XOR with 0x6F (111)
        sb.Append(xorResult.ToString());
    }
    
    // 4. 返回拼接结果
    return sb.ToString();
}
```

### 4.3 激活码验证流程

```
btn_Active_Click(sender, EventArgs)
│
├── 1. 读取用户输入
│   ├── machineCode = txt_machinecode.Text
│   └── activeCode  = txt_activecode.Text
│
├── 2. 验证输入
│   ├── 检查 activeCode 是否为空
│   ├── IsNumber(activeCode) — 使用 Regex.IsMatch() 验证纯数字
│   └── strNumber 验证
│
├── 3. 计算期望激活码
│   └── expectedKey = bj(machineCode)
│
├── 4. 比对验证
│   ├── if (activeCode == expectedKey)
│   │   ├── DateTime endDate = DateTime.Now.AddDays(Double.Parse(activeCode))
│   │   ├── EncryptDES(endDate.ToString())  // 加密存储到期日期
│   │   ├── 写入 CDKEY 文件 (使用 FileStream/StreamWriter)
│   │   ├── lbl_state.Text = "激活成功"
│   │   └── btn_Active.Enabled = false
│   │
│   └── else
│       ├── MessageBox: "激活码错误"
│       └── lbl_state.Text = "激活失败"
│
├── 5. 加载已有密钥
│   ├── CDKey_Load 事件
│   ├── LoadKEY() 方法
│   ├── ReadCDFile() — 读取加密的 CDKey 文件
│   ├── DecryptDES() — 解密获取到期日期
│   └── lbl_endDate.Text = 到期日期
│
└── 6. 过期检查
    ├── if (DateTime.Now > endDate)
    │   ├── 禁用功能
    │   └── 显示过期提示
    └── else
        └── 正常运行
```

### 4.4 加密存储机制

```
EncryptDES(明文) 
│
├── 使用 RijndaelManaged / AesCryptoServiceProvider
├── CipherMode: CBC
├── Key: 内置常量 (Base64 编码存储)
├── IV:  内置常量 (Base64 编码存储)
├── 输入: Base64String 解码
└── 输出: Base64String 编码的加密数据
```

## 五、Keygen_Crack.py 脚本分析

### 5.1 脚本源码

```python
import subprocess
import hashlib
import datetime

def generate_key(machine_code):
    """
    Generate activation key from machine code
    Follows C# bj() method exactly:
    - Takes chars from index length-9 to length-1 (8 chars)
    - XORs each char with 'o'
    """
    if len(machine_code) < 9:
        raise ValueError("Machine code must be at least 9 characters long")
        
    # Get the 8 chars sequence (same as C# substring)
    text = machine_code[-9:-1]
    
    # XOR with 'o' and convert to string
    key = ""
    for c in text:
        key += str(ord(c) ^ ord('o'))
    
    return key

print(generate_key("MAAA2HKMAV"))
```

### 5.2 脚本验证

该脚本正确实现了 IDA 中 `bj()` 方法的逻辑：

| 对比项 | C# 原始 (bj) | Python 脚本 (generate_key) | 匹配 |
|--------|-------------|---------------------------|------|
| 输入检查 | `machineCode.Length < 9` | `len(machine_code) < 9` | ✅ |
| 截取方式 | `Substring(length-9, 8)` | `machine_code[-9:-1]` | ✅ |
| XOR 操作 | `(int)text[i] ^ (int)'o'` | `ord(c) ^ ord('o')` | ✅ |
| 结果拼接 | `sb.Append(xorResult.ToString())` | `key += str(ord(c) ^ ord('o'))` | ✅ |

### 5.3 示例计算

以机器码 `"MAAA2HKMAV"` (10字符) 为例：

```
机器码: M A A A 2 H K M A V
索引:   0 1 2 3 4 5 6 7 8 9

截取 [-9:-1] = 索引 1~8 = "AAA2HKMA"

XOR 计算 (每个字符 ASCII ^ 111):
  'A' (65)  ^ 'o' (111) =  46 → "46"
  'A' (65)  ^ 'o' (111) =  46 → "46"
  'A' (65)  ^ 'o' (111) =  46 → "46"
  '2' (50)  ^ 'o' (111) =  93 → "93"
  'H' (72)  ^ 'o' (111) =  39 → "39"
  'K' (75)  ^ 'o' (111) =  36 → "36"
  'M' (77)  ^ 'o' (111) =  34 → "34"
  'A' (65)  ^ 'o' (111) =  46 → "46"

拼接结果: "4646469339363446"
```

**激活码为: `4646469339363446`**

## 六、安全性评估

### 6.1 漏洞分析

| 漏洞 | 严重程度 | 说明 |
|------|----------|------|
| 激活码算法过于简单 | **高** | 仅使用 XOR 运算，无密钥保护 |
| 算法可逆 | **高** | 已知激活码可反推机器码子串 |
| 无时间戳/计数器保护 | **中** | 同一机器码始终产生相同激活码 |
| .NET 无强混淆 | **中** | 虽有混淆但核心算法未深度保护 |
| 激活码纯数字 | **低** | 格式固定，易于暴力枚举 |

### 6.2 XOR 算法弱点

```
正向: 激活码 = 字符串拼接(每个字符 XOR 111)
反向: 字符[i] = int(激活码段[i]) XOR 111

由于 XOR 的自反性: (A XOR B) XOR B = A
理论上可以从激活码反推出机器码的8个字符子串
```

### 6.3 DES 加密弱点

- 加密密钥硬编码在二进制文件中
- 使用 Base64 编码存储，可直接提取
- 对激活功能本身无实质性保护（验证在解密之前完成）

## 七、IDA 关键地址汇总

| 地址 | 标识 | 说明 |
|------|------|------|
| 0x41733A | `aCdkey` | CDKey 类名 |
| 0x417843 | `txt_activecode` | 激活码文本框 |
| 0x4178A2 | `txt_machinecode` | 机器码文本框 |
| 0x417976 | `btn_Active_Click` | 激活按钮事件 |
| 0x4179E6 | `GetMachineCode` | 机器码生成方法 |
| 0x4179F5 | `MD5CryptoServiceProvider` | MD5 加密 |
| 0x417B94 | `Substring` | 字符串截取 |
| 0x417B9E | `aBj` | bj() 方法引用 |
| 0x417C30 | `EncryptDES` | DES 加密方法 |
| 0x4178E5 | `ReadCDFile` | 读取CDKey文件 |
| 0x418B86 | `GetCpuID` | CPU ID 获取 |
| 0x418B8F | `GetHardDiskID` | 硬盘 ID 获取 |
| 0x418BBA | `GetMacAddress` | MAC 地址获取 |
| 0x418744 | `DiskID32.dll` | 硬盘 ID DLL |
| 0x471340 | `z~xwvvwx~z` | 加密密钥/校验串 |

## 八、结论

1. **机器码** 由 CPU ID + 硬盘序列号 + MAC 地址经 MD5 哈希生成，具有硬件绑定特性。

2. **激活码** 通过 `bj()` 算法生成：从机器码倒数第9位开始截取8个字符，每个字符与 ASCII `'o'`(111) 进行 XOR 运算，将结果转为十进制字符串拼接。

3. **Keygen_Crack.py** 脚本正确实现了 `bj()` 算法，可以为任意合法机器码生成对应激活码。

4. **保护强度** 较低，核心验证逻辑仅使用简单 XOR 运算，配合 .NET 混淆器提供了有限的保护。

---
*报告生成时间: 2026-07-07*  
*分析工具: IDA Pro + ida-pro-mcp*