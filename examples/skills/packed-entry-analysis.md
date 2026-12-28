---
name: 加壳入口分析
version: 1
triggers: 逆向,加壳,脱壳,packed
tags: 逆向
requires: analyze_binary
acceptance: 识别壳类型，给出脱壳或动态绕过路径与验证方法。
fallback: 静态走不通就切渗透探路或动态调试。
---
# 加壳入口分析

## 思路
先看入口特征与节表异常，再判断壳类型与脱壳路径。

## 检查点
1. 壳特征识别
2. 原始入口点定位
3. 脱壳结果验证

## 失败预案
换动态路线，相邻标签探路。
