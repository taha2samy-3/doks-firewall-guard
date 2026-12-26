package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

type teamsMessage struct {
	Type        string            `json:"type"`
	Attachments []teamsAttachment `json:"attachments"`
}

type teamsAttachment struct {
	ContentType string       `json:"contentType"`
	Content     adaptiveCard `json:"content"`
}

type adaptiveCard struct {
	Schema  string          `json:"$schema"`
	Type    string          `json:"type"`
	Version string          `json:"version"`
	Body    []cardElement   `json:"body"`
	MSTeams *msTeamsPayload `json:"msteams,omitempty"`
}

type msTeamsPayload struct {
	Entities []mentionEntity `json:"entities,omitempty"`
}

type mentionEntity struct {
	Type      string        `json:"type"`
	Text      string        `json:"text"`
	Mentioned mentionedUser `json:"mentioned"`
}

type mentionedUser struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type cardElement struct {
	Type   string     `json:"type"`
	Text   string     `json:"text,omitempty"`
	Weight string     `json:"weight,omitempty"`
	Size   string     `json:"size,omitempty"`
	Color  string     `json:"color,omitempty"`
	Wrap   bool       `json:"wrap,omitempty"`
	Facts  []cardFact `json:"facts,omitempty"`
}

type cardFact struct {
	Title string `json:"title"`
	Value string `json:"value"`
}

func formatList(items []string) string {
	if len(items) == 0 {
		return "none"
	}
	return strings.Join(items, ", ")
}

func (r *Runner) sendTeamsAlert(ctx context.Context, cfg Config, client *http.Client, drift Drift, status string, updateErr error) error {
	color := "Warning"
	if updateErr != nil {
		color = "Attention"
	} else if status == "ENFORCED" {
		color = "Good"
	}

	facts := []cardFact{
		{Title: "Cluster", Value: fmt.Sprintf("%s (%s)", drift.ClusterName, drift.ClusterID)},
		{Title: "Action", Value: status},
		{Title: "Firewall Enabled", Value: fmt.Sprintf("%t -> true", drift.PreviousEnabled)},
		{Title: "Removed (Unauthorized)", Value: formatList(drift.Removed)},
		{Title: "Restored (Missing)", Value: formatList(drift.Missing)},
		{Title: "Previous Allowed", Value: formatList(drift.PreviousAllowed)},
		{Title: "Enforced Allowed", Value: formatList(drift.DesiredAllowed)},
		{Title: "Detected At (UTC)", Value: r.now().Format(time.RFC3339)},
	}
	if updateErr != nil {
		facts = append(facts, cardFact{Title: "Error", Value: updateErr.Error()})
	}

	title := fmt.Sprintf("DOKS Control Plane Firewall Drift — %s", drift.ClusterName)
	summary := "Detected drift on DigitalOcean Kubernetes control plane firewall rules."
	return r.postTeamsCard(ctx, cfg, client, title, summary, color, facts, true)
}

func (r *Runner) sendTeamsErrorAlert(ctx context.Context, cfg Config, client *http.Client, clusterID, clusterName string, err error) error {
	label := clusterID
	if clusterName != "" {
		label = fmt.Sprintf("%s (%s)", clusterName, clusterID)
	}
	facts := []cardFact{
		{Title: "Cluster", Value: label},
		{Title: "Status", Value: "CONNECTION / API ERROR"},
		{Title: "Error", Value: err.Error()},
		{Title: "Checked At (UTC)", Value: r.now().Format(time.RFC3339)},
	}
	title := fmt.Sprintf("DOKS Firewall Guard Error — %s", label)
	summary := "Failed to reach or reconcile DigitalOcean Kubernetes control plane firewall."
	return r.postTeamsCard(ctx, cfg, client, title, summary, "Attention", facts, true)
}

func (r *Runner) sendTeamsOKAlert(ctx context.Context, cfg Config, client *http.Client, drift Drift) error {
	facts := []cardFact{
		{Title: "Cluster", Value: fmt.Sprintf("%s (%s)", drift.ClusterName, drift.ClusterID)},
		{Title: "Status", Value: "OK — Compliant (no changes)"},
		{Title: "Allowed Addresses", Value: formatList(drift.DesiredAllowed)},
		{Title: "Checked At (UTC)", Value: r.now().Format(time.RFC3339)},
	}
	title := fmt.Sprintf("DOKS Control Plane Firewall OK — %s", drift.ClusterName)
	summary := "Firewall check completed with no drift detected."
	return r.postTeamsCard(ctx, cfg, client, title, summary, "Good", facts, false)
}

func parseMentionTargets(emailCSV, nameCSV string) []mentionedUser {
	emails := splitCSV(emailCSV)
	if len(emails) == 0 {
		return nil
	}
	names := splitCSV(nameCSV)
	seen := make(map[string]struct{}, len(emails))
	targets := make([]mentionedUser, 0, len(emails))
	for i, email := range emails {
		key := strings.ToLower(email)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		name := email
		if i < len(names) && names[i] != "" {
			name = names[i]
		}
		targets = append(targets, mentionedUser{
			ID:   email,
			Name: name,
		})
	}
	return targets
}

func (r *Runner) postTeamsCard(ctx context.Context, cfg Config, client *http.Client, title, summary, color string, facts []cardFact, withMention bool) error {
	body := []cardElement{
		{
			Type:   "TextBlock",
			Text:   title,
			Weight: "Bolder",
			Size:   "Medium",
			Color:  color,
			Wrap:   true,
		},
		{
			Type: "TextBlock",
			Text: summary,
			Wrap: true,
		},
	}

	var msTeams *msTeamsPayload
	if withMention {
		targets := parseMentionTargets(cfg.TeamsMentionEmail, cfg.TeamsMentionName)
		if len(targets) > 0 {
			tags := make([]string, 0, len(targets))
			entities := make([]mentionEntity, 0, len(targets))
			for _, u := range targets {
				tag := fmt.Sprintf("<at>%s</at>", u.Name)
				tags = append(tags, tag)
				entities = append(entities, mentionEntity{
					Type:      "mention",
					Text:      tag,
					Mentioned: u,
				})
			}
			body = append(body, cardElement{
				Type: "TextBlock",
				Text: fmt.Sprintf("Attention: %s", strings.Join(tags, ", ")),
				Wrap: true,
			})
			msTeams = &msTeamsPayload{
				Entities: entities,
			}
		}
	}

	body = append(body, cardElement{
		Type:  "FactSet",
		Facts: facts,
	})

	msg := teamsMessage{
		Type: "message",
		Attachments: []teamsAttachment{
			{
				ContentType: "application/vnd.microsoft.card.adaptive",
				Content: adaptiveCard{
					Schema:  "http://adaptivecards.io/schemas/adaptive-card.json",
					Type:    "AdaptiveCard",
					Version: "1.4",
					Body:    body,
					MSTeams: msTeams,
				},
			},
		},
	}

	encoded, err := json.Marshal(msg)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.TeamsWebhookURL, bytes.NewReader(encoded))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("Teams webhook returned HTTP %d: %s", resp.StatusCode, string(respBody))
	}
	return nil
}
