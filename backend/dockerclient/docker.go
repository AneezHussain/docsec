package dockerclient

import (
	"context"
	"sort"
	"strings"

	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/image"
	"github.com/docker/docker/client"
)

type Container struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Image   string `json:"image"`
	ImageID string `json:"imageId"`
	Status  string `json:"status"`
	Running bool   `json:"running"`
}

type Image struct {
	ID       string   `json:"id"`
	RepoTags []string `json:"repoTags"`
	Size     int64    `json:"size"`
}

type Service struct {
	client *client.Client
}

func New() (*Service, error) {
	cli, err := client.NewClientWithOpts(client.FromEnv, client.WithAPIVersionNegotiation())
	if err != nil {
		return nil, err
	}
	return &Service{client: cli}, nil
}

func (s *Service) ListContainers(ctx context.Context) ([]Container, error) {
	items, err := s.client.ContainerList(ctx, container.ListOptions{All: true})
	if err != nil {
		return nil, err
	}

	containers := make([]Container, 0, len(items))
	for _, item := range items {
		name := ""
		if len(item.Names) > 0 {
			name = strings.TrimPrefix(item.Names[0], "/")
		}
		containers = append(containers, Container{
			ID:      item.ID,
			Name:    name,
			Image:   item.Image,
			ImageID: item.ImageID,
			Status:  item.Status,
			Running: strings.EqualFold(item.State, "running"),
		})
	}
	return containers, nil
}

func (s *Service) ListImages(ctx context.Context) ([]Image, error) {
	items, err := s.client.ImageList(ctx, image.ListOptions{})
	if err != nil {
		return nil, err
	}

	images := make([]Image, 0, len(items))
	for _, item := range items {
		images = append(images, Image{
			ID:       item.ID,
			RepoTags: item.RepoTags,
			Size:     item.Size,
		})
	}
	return images, nil
}

func (s *Service) ListScannableImageRefs(ctx context.Context) ([]string, error) {
	containers, err := s.ListContainers(ctx)
	if err != nil {
		return nil, err
	}

	seen := make(map[string]struct{})

	// Only scan images that have actual containers (running or stopped)
	for _, c := range containers {
		ref := strings.TrimSpace(c.Image)
		if ref == "" || strings.HasPrefix(ref, "sha256:") {
			continue
		}
		seen[ref] = struct{}{}
	}

	refs := make([]string, 0, len(seen))
	for ref := range seen {
		refs = append(refs, ref)
	}
	sort.Strings(refs)
	return refs, nil
}
