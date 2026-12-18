package crlloader

import (
	"fmt"
	"github.com/gr33nbl00d/caddy-revocation-validator/core"
	"github.com/gr33nbl00d/caddy-revocation-validator/core/httpclient"
	"go.uber.org/zap"
	"strings"
)

type CRLLoaderFactory interface {
	CreatePreferredCrlLoader(crlLocations *core.CRLLocations, logger *zap.Logger) (CRLLoader, error)
}
type DefaultCRLLoaderFactory struct {
	// Downloader is used by the URL loaders it creates; nil means the default timeouts
	Downloader *httpclient.Downloader
}

func (R DefaultCRLLoaderFactory) CreatePreferredCrlLoader(crlLocations *core.CRLLocations, logger *zap.Logger) (CRLLoader, error) {

	if len(crlLocations.CRLUrl) > 0 {
		return &URLLoader{UrlString: crlLocations.CRLUrl, Logger: logger, Downloader: R.Downloader}, nil
	}
	if len(crlLocations.CRLFile) > 0 {
		return &FileLoader{crlLocations.CRLFile, logger}, nil
	}
	cdpLoaders := make([]CRLLoader, 0)
	for _, cdp := range crlLocations.CRLDistributionPoints {
		//todo might add support for LDAP
		if strings.HasPrefix(strings.ToLower(cdp), "http") {
			cdpLoaders = append(cdpLoaders, &URLLoader{UrlString: cdp, Logger: logger, Downloader: R.Downloader})
		} else {
			logger.Warn("unsupported CDP Location Scheme", zap.String("location", cdp))
		}
	}
	if len(cdpLoaders) == 0 {
		return nil, fmt.Errorf("no suitable crl loader found")
	}
	return &MultiSchemesCRLLoader{
		Loaders: cdpLoaders,
		Logger:  logger,
	}, nil
}
