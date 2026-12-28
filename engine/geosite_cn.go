package main

import (
	"bytes"
	_ "embed"

	"github.com/sagernet/sing-box/common/srs"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
)

//go:embed data/geosite-cn.srs
var geositeCNBinary []byte

const geositeCNTag = "geosite-cn"

func loadGeositeCNRuleSet() (option.RuleSet, error) {
	compat, err := srs.Read(bytes.NewReader(geositeCNBinary), false)
	if err != nil {
		return option.RuleSet{}, err
	}
	plain, err := compat.Upgrade()
	if err != nil {
		return option.RuleSet{}, err
	}
	return option.RuleSet{
		Type:          C.RuleSetTypeInline,
		Tag:           badoption.Listable[string]{geositeCNTag},
		InlineOptions: plain,
	}, nil
}
