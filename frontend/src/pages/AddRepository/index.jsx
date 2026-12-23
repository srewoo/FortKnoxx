import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { API } from "@/lib/api";
import { getErrorMessage } from "@/lib/errors";
import { connectionForUrl } from "@/lib/gitConnections";
import axios from "axios";
import { toast } from "sonner";
import AddRepositoryForm from "./AddRepositoryForm";
import useGitConnections from "./useGitConnections";

const AddRepository = () => {
  const [formData, setFormData] = useState({
    name: "",
    url: "",
    access_token: "",
    use_other_token: false,
    branch: "main",
    is_public: false
  });
  const [loading, setLoading] = useState(false);
  const navigate = useNavigate();
  const connections = useGitConnections();
  const connection = connectionForUrl(connections || [], formData.url);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setLoading(true);

    try {
      const provider = connection?.provider || (formData.url.includes("gitlab") ? "gitlab" : "github");
      // No token sent: the backend uses the one saved in Settings.
      const usesSavedToken = connection && !formData.use_other_token;

      const requestData = {
        provider: provider,
        repo_url: formData.url,
        auto_scan: false,
        branch: formData.branch || "main",
        is_public: formData.is_public,
        access_token: formData.is_public || usesSavedToken ? null : formData.access_token
      };

      const response = await axios.post(`${API}/repositories`, requestData);
      toast.success("Repository added successfully!");

      // Navigate to dashboard or repository detail
      const repoId = response.data.repository?.repo_id;
      if (repoId) {
        navigate(`/repository/${repoId}`);
      } else {
        navigate("/");
      }
    } catch (error) {
      console.error("Failed to add repository:", error);
      toast.error(`Failed to add repository: ${getErrorMessage(error)}`);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="max-w-2xl mx-auto">
      <div className="mb-8">
        <h1 className="text-4xl font-bold" data-testid="add-repo-title">Add Repository</h1>
        <p className="text-muted-foreground mt-2">Connect a repository to start security scanning</p>
      </div>

      <AddRepositoryForm
        connection={connection}
        connections={connections}
        formData={formData}
        handleSubmit={handleSubmit}
        loading={loading}
        navigate={navigate}
        setFormData={setFormData}
      />
    </div>
  );
};

export default AddRepository;
