package models

import (
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	xmlNameCenters      = "АккредитованныеУдостоверяющиеЦентры"
	xmlNameCenter       = "УдостоверяющийЦентр"
	xmlNameStateWrapper = "СтатусАккредитации"
	xmlNameState        = "Статус"
	xmlNameComplexes    = "ПрограммноАппаратныеКомплексы"
	xmlNameComplex      = "ПрограммноАппаратныйКомплекс"
	xmlNameKeys         = "КлючиУполномоченныхЛиц"
	xmlNameKey          = "Ключ"
	xmlNameCerts        = "Сертификаты"
	xmlNameCert         = "ДанныеСертификата"
	xmlNameThumbprint   = "Отпечаток"
	xmlNameData         = "Данные"
)

var certPath = map[string]any{
	xmlNameComplex: nil,
	xmlNameKeys:    nil,
	xmlNameKey:     nil,
	xmlNameCerts:   nil,
	xmlNameCert:    nil,
}

type Data struct {
	Centers     []Center
	ToUninstall []string
	ToInstall   []*Cert
}

type Center struct {
	State string
	Certs []Cert
	data  *Data
}

type Cert struct {
	Thumbprint string
	Data       []byte
}

func DecodeData(r io.Reader, installed map[string]any, validStates map[string]any) (*Data, error) {
	d := xml.NewDecoder(r)
	d.Strict = false

	resp := &Data{
		ToUninstall: make([]string, 0),
		ToInstall:   make([]*Cert, 0),
	}

	for {
		token, err := d.Token()
		if err == io.EOF {
			break
		} else if err != nil {
			return nil, err
		}

		switch tt := token.(type) {
		case xml.StartElement:
			switch tt.Name.Local {
			case xmlNameCenters:
				continue
			case xmlNameCenter:
				resp.Centers = append(resp.Centers, Center{
					data: resp,
				})

				err = resp.Centers[len(resp.Centers)-1].decodeCenter(d, installed, validStates)
				if err != nil {
					return nil, err
				}
			default:
				if err = d.Skip(); err != nil {
					return nil, err
				}
			}
		}
	}

	return resp, nil
}

func (c *Center) decodeCenter(d *xml.Decoder, installed map[string]any, validStates map[string]any) error {
	for {
		token, err := d.Token()
		if err == io.EOF {
			break
		} else if err != nil {
			return err
		}

		switch tt := token.(type) {
		case xml.StartElement:
			switch tt.Name.Local {
			case xmlNameStateWrapper:
				st, err := decodeState(d)
				if err != nil {
					return err
				}

				c.State = strings.ToLower(*st)
			case xmlNameComplexes:
				c.Certs, err = decodeCerts(d, installed)
				if err != nil {
					return err
				}
			default:
				if err = d.Skip(); err != nil {
					return err
				}
			}
		case xml.EndElement:
			if tt.Name.Local == xmlNameCenter {
				// break for loop
				goto centerEnd
			}
		}
	}

centerEnd:

	// certs appear before the state
	_, valid := validStates[c.State]

	for i, cert := range c.Certs {
		if valid {
			if _, ok := installed[cert.Thumbprint]; !ok {
				c.data.ToInstall = append(c.data.ToInstall, &c.Certs[i])
			}
		} else {
			cert.Data = nil

			if _, ok := installed[cert.Thumbprint]; ok {
				c.data.ToUninstall = append(c.data.ToUninstall, cert.Thumbprint)
			}
		}
	}

	return nil
}

func decodeCerts(d *xml.Decoder, installed map[string]any) ([]Cert, error) {
	result := make([]Cert, 0)

	for {
		token, err := d.Token()
		if err == io.EOF {
			break
		} else if err != nil {
			return nil, err
		}

		switch tt := token.(type) {
		case xml.StartElement:
			switch tt.Name.Local {
			case xmlNameCert:
				result = append(result, Cert{})
			case xmlNameThumbprint:
				thumb, err := decodeContent(d, xmlNameThumbprint)
				if err != nil {
					return nil, err
				}

				result[len(result)-1].Thumbprint = strings.ToLower(*thumb)
			case xmlNameData:
				if _, ok := installed[result[len(result)-1].Thumbprint]; ok {
					if err = d.Skip(); err != nil {
						return nil, err
					}

					continue
				}

				data, err := decodeContent(d, xmlNameThumbprint)
				if err != nil {
					return nil, err
				}

				result[len(result)-1].Data, err = base64.StdEncoding.DecodeString(*data)
				if err != nil {
					return nil, err
				}
			default:
				if _, ok := certPath[tt.Name.Local]; !ok {
					if err = d.Skip(); err != nil {
						return nil, err
					}
				}
			}
		case xml.EndElement:
			if tt.Name.Local == xmlNameComplexes {
				return result, nil
			}
		}
	}

	return nil, errors.New(fmt.Sprintf("%s invalid xml", xmlNameComplexes))
}

func decodeState(d *xml.Decoder) (*string, error) {
	for {
		token, err := d.Token()
		if err == io.EOF {
			break
		} else if err != nil {
			return nil, err
		}

		switch tt := token.(type) {
		case xml.StartElement:
			switch tt.Name.Local {
			case xmlNameState:
				res, err := decodeContent(d, xmlNameState)
				if err != nil {
					return nil, err
				}

				return res, nil
			default:
				if err = d.Skip(); err != nil {
					return nil, err
				}
			}
		}
	}

	return nil, errors.New(fmt.Sprintf("%s not found", xmlNameState))
}

func decodeContent(d *xml.Decoder, name string) (*string, error) {
	data, err := d.Token()
	if err != nil {
		return nil, err
	}

	chars, ok := data.(xml.CharData)
	if !ok {
		return nil, errors.New(fmt.Sprintf("%s invalid content", name))
	}

	result := string(chars)
	if err = d.Skip(); err != nil {
		return nil, err
	}

	return &result, nil
}
